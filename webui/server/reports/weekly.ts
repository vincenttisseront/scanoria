// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vue consolidée de la semaine (1.1.4) : chaque lundi à partir de 7 h (heure
// de l'appliance), ou dès que la console tourne si elle était arrêtée, les
// problèmes ouverts de la vue consolidée (F16, un problème par ligne avec les
// outils qui le confirment) sont envoyés aux abonnés de « findings.weekly »,
// par courriel (CSV joint, 20 000 lignes au plus), webhook signé, Mattermost, Teams, Matrix
// ou syslog. Aucun réglage : s'abonner suffit, pour toute l'appliance ou pour
// un projet. Une synthèse par portée, un seul envoi par semaine (clé de
// déduplication), aucun arriéré pour un abonnement créé après le lundi.
// Le CSV est produit au moment de l'envoi (données fraîches, jamais stocké).

import type { Queryable } from '../utils/db'
import { notify, type NotifyItem } from '../notify/index'
import { collectExport, findingsCsv, toolsOf } from '../findings/export'
import type { FindingRow } from '../findings/triage'
import { admissibleRows } from './consolidated'

export const WEEKLY_EVENT = 'findings.weekly' as const
/** Heure locale du lundi à partir de laquelle la synthèse part. */
export const WEEKLY_HOUR = 7
/** Problèmes détaillés dans le message ; le CSV joint les contient tous (plafond de l'export). */
export const WEEKLY_ITEMS = 20
const OPEN = ['new', 'confirmed']
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

/** Lundi WEEKLY_HOUR (heure locale) de la semaine de `now`, et la semaine ISO correspondante. */
export function weekStart(now: Date): { at: Date, week: string } {
  const at = new Date(now.getFullYear(), now.getMonth(), now.getDate(), WEEKLY_HOUR, 0, 0, 0)
  at.setDate(at.getDate() - ((at.getDay() + 6) % 7))
  // Semaine ISO du lundi (jeudi de la même semaine).
  const thu = new Date(Date.UTC(at.getFullYear(), at.getMonth(), at.getDate() + 3))
  const year = thu.getUTCFullYear()
  const week = Math.ceil(((thu.getTime() - Date.UTC(year, 0, 1)) / 86_400_000 + 1) / 7)
  return { at, week: `${year}-W${String(week).padStart(2, '0')}` }
}

/** Problèmes ouverts de la vue consolidée pour une portée (projet ou toute l'appliance). */
export async function weeklyRows(db: Queryable, projectId: string | null): Promise<{ rows: FindingRow[], truncated: boolean }> {
  const exp = await collectExport(db, { status: OPEN, view: 'todo', grouped: true, ...(projectId ? { project_id: projectId } : {}) })
  const rows = await admissibleRows(db, exp.items)
  rows.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || a.project_slug.localeCompare(b.project_slug) || a.title.localeCompare(b.title))
  return { rows, truncated: exp.truncated }
}

/** CSV joint au courriel : point-virgule en français (tableur), virgule en anglais. */
export async function weeklyCsv(db: Queryable, projectId: string | null, locale: 'fr' | 'en'): Promise<string> {
  const { rows } = await weeklyRows(db, projectId)
  return findingsCsv(rows, locale === 'fr' ? ';' : ',')
}

export function weeklyFileName(week: string, slug: string | null): string {
  return `scanoria-vue-consolidee-${slug ? `${slug.replace(/[^A-Za-z0-9._-]/g, '_')}-` : ''}${week}.csv`
}

/** Portées à servir : abonnements actifs créés avant le lundi (aucun arriéré, aucun calcul inutile). */
async function scopes(db: Queryable, at: Date): Promise<(string | null)[]> {
  const r = await db.query<{ project_id: string | null }>(
    `SELECT DISTINCT s.project_id::text FROM notification_subscriptions s
       JOIN notification_channels c ON c.id = s.channel_id AND c.enabled
       LEFT JOIN projects p ON p.id = s.project_id
      WHERE s.event = $1 AND (s.project_id IS NULL OR p.archived_at IS NULL)
        AND date_trunc('milliseconds', s.created_at) <= $2`, [WEEKLY_EVENT, at])
  return r.rows.map(x => x.project_id)
}

// Portées déjà servies par ce processus, et dernier essai sans envoi enregistré
// (aucun destinataire éligible, ou erreur journalisée par notify) : nouvel essai
// au plus toutes les 15 minutes, jamais à chaque tour.
const served = new Set<string>()
const retryAt = new Map<string, number>()
const RETRY_MS = 15 * 60_000
/** Le tour des notifications passe toutes les quelques secondes : la synthèse n'est relevée qu'une fois par minute. */
let lastTick = 0

/** Relevé périodique (une fois par minute au plus) : rend le nombre d'envois enregistrés. */
export async function weeklyExportTick(db: Queryable, now = new Date(), opts: { force?: boolean } = {}): Promise<number> {
  if (!opts.force && now.getTime() - lastTick < 60_000 && now.getTime() >= lastTick) return 0
  lastTick = now.getTime()
  const { at, week } = weekStart(now)
  if (now < at) return 0
  let n = 0
  for (const projectId of await scopes(db, at)) {
    const dedupKey = `${WEEKLY_EVENT}:${week}:${projectId ?? 'all'}`
    if (served.has(dedupKey) || (retryAt.get(dedupKey) ?? 0) > now.getTime()) continue
    const known = await db.query(`SELECT 1 FROM notification_deliveries WHERE dedup_key = $1 LIMIT 1`, [dedupKey])
    if (known.rows.length) {
      served.add(dedupKey)
      continue
    }
    const project = projectId
      ? (await db.query<{ id: string, slug: string, name: string }>(`SELECT id::text, slug, name FROM projects WHERE id = $1`, [projectId])).rows[0]
      : undefined
    if (projectId && !project) continue
    const { rows, truncated } = await weeklyRows(db, projectId)
    const since = at.getTime() - 7 * 86_400_000
    const items: NotifyItem[] = rows.slice(0, WEEKLY_ITEMS).map(r => ({
      kind: 'finding', id: r.id, severity: r.severity,
      label: `${projectId ? '' : `${r.project_slug} · `}${r.title}`.slice(0, 200),
      detail: [r.path ? `${r.path}${r.start_line ? `:${r.start_line}` : ''}` : r.package?.name ?? '', toolsOf(r).join(', ')].filter(Boolean).join(' · ').slice(0, 200),
    }))
    const sent = await notify(db, {
      event: WEEKLY_EVENT,
      projectId,
      exactScope: true,
      dedupKey,
      occurredAt: at,
      data: {
        title: week,
        ...(project ? { project } : {}),
        facts: {
          week,
          open: rows.length,
          open_critical: rows.filter(r => r.severity === 'critical').length,
          open_high: rows.filter(r => r.severity === 'high').length,
          new_this_week: rows.filter(r => Date.parse(r.first_seen_at) >= since).length,
          // Plus de 20 000 problèmes : le CSV et les comptes sont partiels, la console a tout.
          ...(truncated ? { truncated: true } : {}),
        },
        items,
        link: projectId ? `/findings?project_id=${projectId}` : '/findings',
      },
    })
    if (sent > 0) served.add(dedupKey)
    else retryAt.set(dedupKey, now.getTime() + RETRY_MS)
    n += sent
  }
  return n
}
