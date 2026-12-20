// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.6 (W18, docs/VEILLE.md) : résumé de veille hebdomadaire. Chaque lundi à
// partir de 7 h (heure de l'appliance, comme la vue consolidée de la
// semaine), ou dès que la console tourne si elle était arrêtée, les faits de
// la semaine écoulée sont calculés SANS IA :
// - avis apparus dans nos projets (regroupés par alias, comme la page Veille)
//   et, parmi eux, ceux à haut risque (W13) ; projets touchés ;
// - alertes immédiates envoyées (W13), par raison ;
// - résultats de dépendance corrigés ;
// - avis ouverts et avis à haut risque encore ouverts ;
// - avis retirés (W15) qui touchaient nos résultats ;
// - bases de la veille trop anciennes (W19).
// Ils sont enregistrés (veille_digests), puis l'IA en rédige un résumé
// (summarize-veille, marqué IA) à partir d'une vue recalculée au moment de
// l'envoi, sans les projets « aucun envoi à l'IA ». Dès que le résumé est
// prêt (ou sans connecteur, tâche en échec, ou 30 minutes écoulées), il part aux abonnés de
// veille.weekly ; il est montré sur la page Veille et repris dans le rapport
// mensuel I20. Rien n'entre dans un verdict ni ne change un statut.

import type pg from 'pg'
import { withTransaction, type Queryable } from '../utils/db'
import { enqueueAiTask } from '../ai/enqueue'
import { notify, type NotifyItem } from '../notify/index'
import { weekStart } from '../reports/weekly'
import { veilleSources } from './sources'
import { buildDigestData } from './digest-facts'
import type { DigestData } from './digest-input'

export const DIGEST_EVENT = 'veille.weekly' as const
export const DIGEST_TASK = 'summarize-veille' as const
/** Attente du résumé IA au plus, après quoi le résumé part sans lui. */
export const DIGEST_AI_WAIT_MS = 30 * 60_000
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')
export { DIGEST_TOP, buildDigestData, type BuildDigestOptions } from './digest-facts'
export type { DigestAdvisory, DigestAiInput, DigestData, DigestFacts } from './digest-input'
export { aiInputOf } from './digest-input'

// ---- résumé enregistré, puis envoyé ------------------------------------------------------

export interface DigestSummary {
  headline: string
  week_summary: string
  actions: string[]
  model: string
  digest: string | null
}

export interface DigestView {
  id: string
  week: string
  period_start: string
  period_end: string
  status: 'pending' | 'sent'
  created_at: string
  data: DigestData
  /** Résumé IA prêt (marqué IA), ou null (sans connecteur, en cours, en échec). */
  summary: DigestSummary | null
  /** Le résumé IA est encore en file. */
  summary_pending: boolean
}

async function summaryOf(db: Queryable, id: string, locale: 'fr' | 'en'): Promise<{ pending: boolean, summary: DigestSummary | null }> {
  const { rows } = await db.query<{ status: string, output: { headline?: unknown, week_summary?: unknown, actions?: unknown } | null, model: string | null, model_digest: string | null }>(
    `SELECT status, output, model, model_digest FROM ai_tasks
      WHERE kind = $3 AND subject_type = 'digest' AND subject_id = $1
      ORDER BY (locale = $2) DESC, created_at DESC LIMIT 1`, [id, locale, DIGEST_TASK])
  const t = rows[0]
  if (!t) return { pending: false, summary: null }
  if (t.status === 'queued' || t.status === 'running') return { pending: true, summary: null }
  const o = t.output
  if (t.status !== 'done' || typeof o?.headline !== 'string' || typeof o.week_summary !== 'string') return { pending: false, summary: null }
  const actions = Array.isArray(o.actions) ? o.actions.filter((a): a is string => typeof a === 'string').slice(0, 5) : []
  return { pending: false, summary: { headline: o.headline, week_summary: o.week_summary, actions, model: t.model ?? '?', digest: t.model_digest } }
}

interface DigestRow { id: string, week: string, period_start: Date, period_end: Date, status: 'pending' | 'sent', created_at: Date, data: DigestData }

async function viewOf(db: Queryable, row: DigestRow, locale: 'fr' | 'en'): Promise<DigestView> {
  const s = await summaryOf(db, row.id, locale)
  return {
    id: row.id, week: row.week, period_start: iso(row.period_start), period_end: iso(row.period_end), status: row.status,
    created_at: iso(row.created_at), data: row.data, summary: s.summary, summary_pending: s.pending,
  }
}

/** Dernier résumé (page Veille). */
export async function latestDigest(db: Queryable, locale: 'fr' | 'en'): Promise<DigestView | null> {
  const { rows } = await db.query<DigestRow>(
    `SELECT id::text, week, period_start, period_end, status, created_at, data FROM veille_digests ORDER BY period_start DESC LIMIT 1`)
  return rows[0] ? viewOf(db, rows[0], locale) : null
}

async function defaultLocale(db: Queryable): Promise<'fr' | 'en'> {
  const s = await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = 'ui.default_locale'`)
  return s.rows[0]?.value === 'en' ? 'en' : 'fr'
}

/** Données de la notification : faits à plat (contrat 43), avis de la semaine, lien vers la page Veille. */
export function digestNotifyData(id: string, d: DigestData): Parameters<typeof notify>[1]['data'] {
  const f = d.facts
  const items: NotifyItem[] = d.top.map(a => ({
    kind: 'advisory',
    severity: a.severity,
    label: `${a.key} · ${a.title}`.slice(0, 200),
    detail: [a.projects.map(p => p.name).join(', ') + (a.project_count > a.projects.length ? ` (+${a.project_count - a.projects.length})` : ''), a.components.join(', ')]
      .filter(Boolean).join(' · ').slice(0, 200),
  }))
  return {
    title: d.week,
    digest: { id },
    facts: {
      week: d.week,
      advisories_new: f.advisories_new,
      advisories_new_high_risk: f.advisories_new_high_risk,
      projects_touched: f.projects_touched,
      alerts: f.alerts,
      fixed: f.fixed,
      open_high_risk: f.open_high_risk,
      withdrawn: f.withdrawn,
      ...(f.stale_sources.length ? { stale_sources: f.stale_sources.join(', ') } : {}),
      ...(d.truncated ? { partial: true } : {}),
    },
    items,
    link: '/veille',
  }
}

export interface DigestTickResult { created: number, sent: number }

/** Le tour des notifications passe toutes les quelques secondes : le résumé n'est relevé qu'une fois par minute. */
let lastTick = 0

/**
 * Relevé périodique : crée le résumé de la semaine écoulée (lundi 7 h à
 * lundi 7 h, étiqueté par la semaine ISO qu'il couvre), puis l'envoie quand
 * le texte IA est prêt (ou sans lui). L'envoi et le passage à « envoyé » se
 * font dans une même transaction : une erreur laisse le résumé en attente,
 * repris au tour suivant ; deux tours concurrents n'envoient qu'une fois
 * (ligne verrouillée, clé de déduplication par semaine).
 */
export async function veilleDigestTick(pool: pg.Pool, now = new Date(), opts: { force?: boolean, staleSources?: () => Promise<string[]> } = {}): Promise<DigestTickResult> {
  const out: DigestTickResult = { created: 0, sent: 0 }
  if (!opts.force && now.getTime() - lastTick < 60_000 && now.getTime() >= lastTick) return out
  lastTick = now.getTime()
  const { at } = weekStart(now)
  if (now < at) return out
  // Lundi 7 h précédent en heure locale (un changement d'heure dans la semaine ne décale rien).
  const start = new Date(at)
  start.setDate(start.getDate() - 7)
  const week = weekStart(start).week
  const locale = await defaultLocale(pool)
  const known = await pool.query(`SELECT 1 FROM veille_digests WHERE week = $1`, [week])
  // Aucun projet enregistré (appliance neuve) : rien à résumer, aucun envoi.
  const hasProjects = known.rows.length ? true : (await pool.query(`SELECT 1 FROM projects WHERE archived_at IS NULL LIMIT 1`)).rows.length > 0
  if (!known.rows.length && hasProjects) {
    const stale = await (opts.staleSources ?? defaultStale)().catch(() => [])
    const data = await buildDigestData(pool, start, at, week, { staleSources: stale })
    const ins = await pool.query<{ id: string }>(
      `INSERT INTO veille_digests (week, period_start, period_end, data) VALUES ($1, $2, $3, $4)
       ON CONFLICT (week) DO NOTHING RETURNING id::text`, [week, start, at, JSON.stringify(data)])
    if (ins.rows[0]) {
      out.created = 1
      // Sans file IA (erreur), le résumé part sans texte IA : summaryOf ne voit aucune tâche en attente.
      await enqueueAiTask(pool, { kind: DIGEST_TASK, subjectType: 'digest', subjectId: ins.rows[0].id, projectId: null, locale, priority: 10 })
        .catch((e: unknown) => console.error(`[veille] digest ${week}: AI task not queued: ${(e as Error).message}`))
    }
  }
  const pending = await pool.query<DigestRow>(
    `SELECT id::text, week, period_start, period_end, status, created_at, data FROM veille_digests
      WHERE status = 'pending' ORDER BY period_start LIMIT 3`)
  for (const row of pending.rows) {
    const { pending: waiting } = await summaryOf(pool, row.id, locale)
    if (waiting && now.getTime() - row.created_at.getTime() < DIGEST_AI_WAIT_MS) continue
    out.sent += await withTransaction(pool, async (tx) => {
      const mark = await tx.query(`UPDATE veille_digests SET status = 'sent', sent_at = now() WHERE id = $1 AND status = 'pending'`, [row.id])
      if (!mark.rowCount) return 0
      // Instant de l'envoi (et non fin de la semaine) : un abonnement créé depuis lundi 7 h, par
      // exemple l'abonnement par défaut posé à la mise à jour, reçoit ce résumé.
      return notify(tx, {
        event: DIGEST_EVENT,
        projectId: null,
        exactScope: true,
        dedupKey: `${DIGEST_EVENT}:${row.week}`,
        data: digestNotifyData(row.id, row.data),
        throwOnError: true,
      })
    }).catch((e: unknown) => {
      console.error(`[veille] digest ${row.week}: not sent, retried at the next tick: ${(e as Error).message}`)
      return 0
    })
  }
  return out
}

async function defaultStale(): Promise<string[]> {
  const v = await veilleSources()
  return v.stale.map(id => v.sources.find(s => s.id === id)?.name ?? id)
}
