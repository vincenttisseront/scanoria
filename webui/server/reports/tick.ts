// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10, I20 : production du rapport mensuel. Le premier de chaque mois (ou dès
// que la console tourne, si elle était arrêtée ce jour-là), un rapport global
// et un rapport par projet abonné (abonnement report.monthly d'un projet)
// sont créés pour le mois écoulé :
// 1. agrégats calculés et enregistrés (monthly.ts), tâche IA I20 demandée ;
// 2. dès que le commentaire IA est prêt (ou sans connecteur, projet « aucun
//    envoi à l'IA », tâche en échec, ou 30 minutes écoulées), le PDF est
//    produit, écrit sur disque de façon atomique avec son empreinte, puis
//    envoyé aux abonnés de report.monthly.

import { createHash, randomUUID } from 'node:crypto'
import { mkdir, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type pg from 'pg'
import { withTransaction, type Queryable } from '../utils/db'
import { enqueueAiTask, connectorEnabled } from '../ai/enqueue'
import { notify } from '../notify/index'
import { aiInputOf, buildMonthlyData, previousPeriod, type MonthlyData } from './monthly'
import { renderMonthlyPdf, type MonthlyComment } from './pdf'

export const AI_WAIT_MS = 30 * 60_000
const NIL = '00000000-0000-0000-0000-000000000000'

export function reportsDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.NUXT_REPORTS_DIR || '/var/lib/scanoria/console/reports'
}

export function reportPath(id: string, dir = reportsDir()): string {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) throw new Error('invalid report id')
  return join(dir, `${id.toLowerCase()}.pdf`)
}

async function defaultLocale(db: Queryable): Promise<'fr' | 'en'> {
  const s = await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = 'ui.default_locale'`)
  return s.rows[0]?.value === 'en' ? 'en' : 'fr'
}

/** Rapports à produire pour la période : global, et chaque projet abonné. */
export async function ensureReports(db: Queryable, period: string): Promise<number> {
  const r = await db.query(
    `INSERT INTO monthly_reports (period, project_id)
     SELECT $1::date, x.project_id FROM (
       SELECT NULL::uuid AS project_id
       UNION SELECT DISTINCT s.project_id FROM notification_subscriptions s JOIN projects p ON p.id = s.project_id
        WHERE s.event = 'report.monthly' AND p.archived_at IS NULL) x
     ON CONFLICT (period, COALESCE(project_id, '${NIL}'::uuid)) DO NOTHING`, [period])
  return r.rowCount ?? 0
}

interface ReportRow { id: string, period: string, project_id: string | null, data: (MonthlyData & { ai_input?: unknown }) | null, created_at: Date, ai_opt_out: boolean | null }

async function prepare(db: Queryable, row: ReportRow): Promise<void> {
  const locale = await defaultLocale(db)
  // 1.3.6 (W18) : titres des résumés de veille IA seulement si le connecteur est actif.
  const data = await buildMonthlyData(db, row.period, row.project_id, locale, { aiNotes: await connectorEnabled() })
  // Vue IA : agrégats seulement ; la vue globale est recalculée sans les projets « aucun envoi à l'IA ».
  const aiView = row.project_id ? (row.ai_opt_out ? null : data) : await buildMonthlyData(db, row.period, null, locale, { aiOnly: true })
  const stored = { ...data, ai_input: aiView ? aiInputOf(aiView) : null }
  await db.query(`UPDATE monthly_reports SET data = $2 WHERE id = $1 AND status = 'pending'`, [row.id, JSON.stringify(stored)])
  if (aiView) await enqueueAiTask(db, { kind: 'comment-monthly-report', subjectType: 'report', subjectId: row.id, projectId: null, locale, priority: 10 })
}

async function comment(db: Queryable, id: string, locale: 'fr' | 'en'): Promise<{ ready: boolean, comment: MonthlyComment | null }> {
  const { rows } = await db.query<{ status: string, output: { headline?: string, trends?: string, attention?: string[] } | null, model: string | null, model_digest: string | null }>(
    `SELECT status, output, model, model_digest FROM ai_tasks
      WHERE kind = 'comment-monthly-report' AND subject_type = 'report' AND subject_id = $1
      ORDER BY (locale = $2) DESC, created_at DESC LIMIT 1`, [id, locale])
  const t = rows[0]
  if (!t) return { ready: true, comment: null }
  if (t.status === 'queued' || t.status === 'running') return { ready: false, comment: null }
  const o = t.output
  if (t.status !== 'done' || !o?.headline || !o.trends) return { ready: true, comment: null }
  return { ready: true, comment: { headline: o.headline, trends: o.trends, attention: Array.isArray(o.attention) ? o.attention : [], model: t.model ?? '?', digest: t.model_digest } }
}

/**
 * 1.3.6 (W18) : connecteur coupé entre la préparation et la fin du rapport :
 * les titres des résumés de veille IA déjà relevés ne sont pas imprimés.
 */
function withoutVeilleAi<T extends { data: MonthlyData }>(row: T, ai: boolean): T {
  if (ai || !row.data.veille?.some(w => w.summary)) return row
  return { ...row, data: { ...row.data, veille: row.data.veille.map(w => ({ ...w, summary: null })) } }
}

async function finish(db: Queryable, row: ReportRow & { data: MonthlyData }, c: MonthlyComment | null, dir: string): Promise<void> {
  const pdf = await renderMonthlyPdf(row.data, c, new Date())
  const sha = createHash('sha256').update(pdf).digest('hex')
  await mkdir(dir, { recursive: true, mode: 0o750 })
  const final = reportPath(row.id, dir)
  const tmp = join(dir, `.${randomUUID()}.tmp`)
  await writeFile(tmp, pdf, { mode: 0o640 })
  await rename(tmp, final)
  const r = await db.query(
    `UPDATE monthly_reports SET status = 'done', pdf_sha256 = $2, pdf_size = $3, error = NULL WHERE id = $1 AND status = 'pending'`, [row.id, sha, pdf.length])
  if (!r.rowCount) {
    // Rapport refait ou supprimé entre-temps : le fichier écrit ne sert plus.
    await rm(final, { force: true })
    return
  }
  const d = row.data
  await notify(db, {
    event: 'report.monthly', projectId: row.project_id, dedupKey: `report.monthly:${row.id}`,
    data: {
      title: `${d.period.slice(0, 7)}${d.project ? ` · ${d.project.name}` : ''}`,
      ...(d.project ? { project: d.project } : {}),
      facts: {
        new: Object.values(d.findings.new_by_severity).reduce((a, b) => a + b, 0),
        fixed: Object.values(d.findings.fixed_by_severity).reduce((a, b) => a + b, 0),
        open: Object.values(d.findings.open_by_severity).reduce((a, b) => a + b, 0),
        open_critical: d.findings.open_by_severity.critical,
        commented_by_ai: !!c,
      },
      link: `/reports?id=${row.id}`,
    },
  })
}

/** Une passe : rapports du mois écoulé créés, préparés, puis terminés. */
export async function monthlyReportTick(db: Queryable, now = new Date(), dir = reportsDir()): Promise<{ created: number, prepared: number, done: number, errors: number }> {
  const out = { created: 0, prepared: 0, done: 0, errors: 0 }
  out.created = await ensureReports(db, previousPeriod(now))
  const { rows } = await db.query<ReportRow>(
    `SELECT r.id::text, to_char(r.period, 'YYYY-MM-DD') AS period, r.project_id::text, r.data, r.created_at, p.ai_opt_out
       FROM monthly_reports r LEFT JOIN projects p ON p.id = r.project_id
      WHERE r.status = 'pending' ORDER BY r.created_at LIMIT 20`)
  const ai = rows.length ? await connectorEnabled().catch(() => false) : false
  for (const row of rows) {
    try {
      if (!row.data) {
        await prepare(db, row)
        out.prepared += 1
        continue
      }
      const locale = row.data.locale === 'en' ? 'en' : 'fr'
      const c = await comment(db, row.id, locale)
      const waited = now.getTime() - row.created_at.getTime() > AI_WAIT_MS
      if (!c.ready && ai && !waited) continue
      await finish(db, withoutVeilleAi(row as ReportRow & { data: MonthlyData }, ai), c.comment, dir)
      out.done += 1
    }
    catch (err) {
      out.errors += 1
      await db.query(`UPDATE monthly_reports SET status = 'error', error = $2 WHERE id = $1`, [row.id, (err as Error).message.slice(0, 1000)])
    }
  }
  return out
}

/** À la demande (administrateur) : le rapport d'une période et d'une portée est refait. */
export async function regenerateReport(pool: pg.Pool, period: string, projectId: string | null, dir = reportsDir()): Promise<string> {
  // Une transaction : l'ancien rapport n'est retiré que si le nouveau est créé.
  const { id, old } = await withTransaction(pool, async (c) => {
    const del = await c.query<{ id: string }>(
      `DELETE FROM monthly_reports WHERE period = $1 AND COALESCE(project_id, '${NIL}'::uuid) = COALESCE($2::uuid, '${NIL}'::uuid) RETURNING id::text`, [period, projectId])
    const ins = await c.query<{ id: string }>(`INSERT INTO monthly_reports (period, project_id) VALUES ($1, $2) RETURNING id::text`, [period, projectId])
    return { id: ins.rows[0]!.id, old: del.rows.map(r => r.id) }
  })
  for (const r of old) await rm(reportPath(r, dir), { force: true })
  return id
}
