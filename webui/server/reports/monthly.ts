// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : agrégats du rapport mensuel, global ou par projet, pour un mois
// [period, period + 1 mois[ : tendances par gravité (comparées au mois
// précédent), dette (résultats ouverts et leur âge), délais de correction,
// exceptions qui expirent, couverture (G15), santé des analyses (G20),
// état des bases et, pour le rapport global, semaines de veille (W18).
// Seulement des nombres et des métadonnées (projet, module, avis publics,
// type de trou de couverture) : jamais de code, de chemin ni de message de
// résultat. Les analyses d'essai (F13) et les résultats IA non confirmés
// n'y comptent pas.

import type { Queryable } from '../utils/db'
import { readModulesState } from '../utils/catalog'
import { getConfig } from '../utils/config'
import { buildDigestData } from '../veille/digest-facts'
import type { DigestData } from '../veille/digest-input'

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
export type SeverityCounts = Record<(typeof SEVERITIES)[number], number>

export interface MonthlyProjectRow {
  id: string
  slug: string
  name: string
  ai_opt_out: boolean
  new: number
  fixed: number
  open: number
  open_critical: number
  open_high: number
}

export interface MonthlyData {
  schema: 'scanoria-monthly-report/1'
  period: string
  period_end: string
  scope: 'global' | 'project'
  project: { id: string, slug: string, name: string } | null
  locale: 'fr' | 'en'
  findings: {
    new_by_severity: SeverityCounts
    fixed_by_severity: SeverityCounts
    previous: { new_total: number, fixed_total: number }
    open_by_severity: SeverityCounts
    open_age: { lt30: number, d30_90: number, gt90: number }
    secrets_to_revoke: number
  }
  fix_delay_days: { count: number, median: number | null, p90: number | null }
  exceptions: { active: number, expiring_30d: number, requested: number }
  coverage: { scans_with_gaps: number, gaps_by_kind: Record<string, number> }
  scans: { total: number, done: number, error: number, cancelled: number, avg_duration_s: number | null, failed_modules: { module: string, count: number }[] }
  feeds: { id: string, status: string, updated_at: string | null }[]
  projects: MonthlyProjectRow[]
  /** 1.3.6 (W18) : résumés de veille des semaines qui commencent dans le mois (rapport global seulement). */
  veille?: MonthlyVeilleWeek[]
}

/** Une semaine de veille (W18) reprise dans le rapport mensuel : faits calculés sans IA et titre du résumé IA, s'il existe. */
export interface MonthlyVeilleWeek {
  week: string
  period_start: string
  advisories_new: number
  advisories_new_high_risk: number
  alerts: number
  fixed: number
  open_high_risk: number
  stale_sources: string[]
  /** Identifiants des trois avis les plus risqués de la semaine. */
  top: string[]
  /** Titre du résumé rédigé par l'IA (marqué IA), absent de la vue envoyée à l'IA. */
  summary: { headline: string, model: string, digest: string | null } | null
}

/** Premier jour du mois (UTC) qui précède `now` : la période du rapport du 1er. */
export function previousPeriod(now: Date): string {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1))
  return d.toISOString().slice(0, 10)
}

export function periodEnd(period: string): string {
  const [y, m] = period.split('-').map(Number) as [number, number]
  return new Date(Date.UTC(y, m, 1)).toISOString().slice(0, 10)
}

function counts(rows: { severity: string, n: number }[]): SeverityCounts {
  const out: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const r of rows) if (r.severity in out) out[r.severity as keyof SeverityCounts] = r.n
  return out
}

const OPEN = `f.status IN ('new', 'confirmed') AND (f.origin <> 'ai' OR f.ai_confirmed_at IS NOT NULL)`
const COUNTED = `(f.origin <> 'ai' OR f.ai_confirmed_at IS NOT NULL)`

export interface BuildOptions {
  /** Vue envoyée à l'IA (I20) : les projets « aucun envoi à l'IA » en sont absents. */
  aiOnly?: boolean
  /** 1.3.6 (W18) : connecteur actif, les titres des résumés de veille IA sont repris (sinon aucun texte IA). */
  aiNotes?: boolean
}

export async function buildMonthlyData(db: Queryable, period: string, projectId: string | null, locale: 'fr' | 'en' = 'fr', opts: BuildOptions = {}): Promise<MonthlyData> {
  const end = periodEnd(period)
  const prev = new Date(Date.UTC(Number(period.slice(0, 4)), Number(period.slice(5, 7)) - 2, 1)).toISOString().slice(0, 10)
  // $1 projet (NULL : tous les projets non archivés), $2 début, $3 fin.
  const optOut = opts.aiOnly ? ' AND NOT ai_opt_out' : ''
  // « $2::date <= $3::date » (toujours vrai) type les bornes pour les requêtes qui n'en lisent qu'une.
  const scope = `$2::date <= $3::date AND f.project_id IN (SELECT id FROM projects WHERE (($1::uuid IS NULL AND archived_at IS NULL) OR id = $1::uuid)${optOut})`
  const p = [projectId, period, end]
  const q = async <T>(sql: string, params: unknown[] = p) => (await db.query<T & Record<string, unknown>>(sql, params)).rows
  const project = projectId
    ? (await q<{ id: string, slug: string, name: string }>(`SELECT id::text, slug, name FROM projects WHERE id = $1`, [projectId]))[0] ?? null
    : null

  const newRows = await q<{ severity: string, n: number }>(
    `SELECT f.severity, count(*)::int AS n FROM findings f WHERE ${scope} AND ${COUNTED} AND f.created_at >= $2 AND f.created_at < $3 GROUP BY 1`)
  const fixedRows = await q<{ severity: string, n: number }>(
    `SELECT f.severity, count(*)::int AS n FROM findings f WHERE ${scope} AND ${COUNTED} AND f.status = 'fixed' AND f.status_at >= $2 AND f.status_at < $3 GROUP BY 1`)
  const prevTotals = (await q<{ new_total: number, fixed_total: number }>(
    `SELECT count(*) FILTER (WHERE f.created_at >= $2 AND f.created_at < $3)::int AS new_total,
            count(*) FILTER (WHERE f.status = 'fixed' AND f.status_at >= $2 AND f.status_at < $3)::int AS fixed_total
       FROM findings f WHERE ${scope} AND ${COUNTED}`, [projectId, prev, period]))[0]!
  const openRows = await q<{ severity: string, n: number }>(
    `SELECT f.severity, count(*)::int AS n FROM findings f WHERE ${scope} AND ${OPEN} AND f.created_at < $3 GROUP BY 1`)
  const age = (await q<{ lt30: number, d30_90: number, gt90: number, secrets: number }>(
    `SELECT count(*) FILTER (WHERE $3::date - f.created_at::date < 30)::int AS lt30,
            count(*) FILTER (WHERE $3::date - f.created_at::date BETWEEN 30 AND 90)::int AS d30_90,
            count(*) FILTER (WHERE $3::date - f.created_at::date > 90)::int AS gt90,
            count(*) FILTER (WHERE f.secret_state = 'to-revoke')::int AS secrets
       FROM findings f WHERE ${scope} AND ${OPEN} AND f.created_at < $3`))[0]!
  const delay = (await q<{ count: number, median: number | null, p90: number | null }>(
    `SELECT count(*)::int AS count,
            round(percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM f.status_at - f.created_at) / 86400)::numeric, 1)::float AS median,
            round(percentile_cont(0.9) WITHIN GROUP (ORDER BY extract(epoch FROM f.status_at - f.created_at) / 86400)::numeric, 1)::float AS p90
       FROM findings f WHERE ${scope} AND ${COUNTED} AND f.status = 'fixed' AND f.status_at >= $2 AND f.status_at < $3`))[0]!
  const escope = scope.replace(/f\.project_id/g, 'e.project_id')
  const exc = (await q<{ active: number, expiring: number, requested: number }>(
    `SELECT count(*) FILTER (WHERE e.status = 'approved' AND e.expires_on >= $3::date)::int AS active,
            count(*) FILTER (WHERE e.status = 'approved' AND e.expires_on >= $3::date AND e.expires_on < $3::date + 30)::int AS expiring,
            count(*) FILTER (WHERE e.status = 'requested' AND e.expires_on >= $3::date)::int AS requested
       FROM exceptions e WHERE ${escope} AND e.revoked_at IS NULL AND e.created_at < $3`))[0]!
  const sscope = scope.replace(/f\.project_id/g, 's.project_id')
  const scans = (await q<{ total: number, done: number, error: number, cancelled: number, avg: number | null }>(
    `SELECT count(*)::int AS total, count(*) FILTER (WHERE s.status = 'done')::int AS done,
            count(*) FILTER (WHERE s.status = 'error')::int AS error, count(*) FILTER (WHERE s.status = 'cancelled')::int AS cancelled,
            round(avg(extract(epoch FROM s.finished_at - s.started_at)) FILTER (WHERE s.status = 'done' AND s.started_at IS NOT NULL))::int AS avg
       FROM scans s WHERE ${sscope} AND s.trigger NOT IN ('trial', 'local') AND s.queued_at >= $2 AND s.queued_at < $3`))[0]!
  const failedModules = await q<{ module: string, count: number }>(
    `SELECT m.module_id AS module, count(*)::int AS count FROM scan_modules m JOIN scans s ON s.id = m.scan_id
      WHERE ${sscope} AND s.trigger NOT IN ('trial', 'local') AND s.queued_at >= $2 AND s.queued_at < $3
        AND m.status IN ('error', 'timeout', 'oom', 'invalid-output', 'missing')
      GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`)
  const gaps = await q<{ kind: string, n: number, scans: number }>(
    `WITH last AS (
       SELECT DISTINCT ON (s.project_id) s.id, s.coverage FROM scans s
        WHERE ${sscope} AND s.trigger NOT IN ('trial', 'local') AND s.status = 'done' AND s.queued_at < $3
        ORDER BY s.project_id, s.queued_at DESC)
     SELECT g->>'kind' AS kind, count(*)::int AS n, (SELECT count(*)::int FROM last
              WHERE jsonb_typeof(last.coverage->'gaps') = 'array' AND jsonb_array_length(last.coverage->'gaps') > 0) AS scans
       FROM last, jsonb_array_elements(CASE WHEN jsonb_typeof(last.coverage->'gaps') = 'array' THEN last.coverage->'gaps' ELSE '[]'::jsonb END) g
      WHERE g->>'kind' ~ '^[a-z0-9-]{1,40}$' GROUP BY 1 ORDER BY 1`)
  // Analyses avec trous, comptées à part : un trou d'un type illisible compte aussi.
  const withGaps = (await q<{ n: number }>(
    `SELECT count(*)::int AS n FROM (
       SELECT DISTINCT ON (s.project_id) s.coverage FROM scans s
        WHERE ${sscope} AND s.trigger NOT IN ('trial', 'local') AND s.status = 'done' AND s.queued_at < $3
        ORDER BY s.project_id, s.queued_at DESC) last
      WHERE jsonb_typeof(last.coverage->'gaps') = 'array' AND jsonb_array_length(last.coverage->'gaps') > 0`))[0]?.n ?? 0
  const projects = projectId
    ? []
    : await q<MonthlyProjectRow>(
        `SELECT p.id::text, p.slug, p.name, p.ai_opt_out,
              count(f.id) FILTER (WHERE f.created_at >= $2 AND f.created_at < $3)::int AS new,
              count(f.id) FILTER (WHERE f.status = 'fixed' AND f.status_at >= $2 AND f.status_at < $3)::int AS fixed,
              count(f.id) FILTER (WHERE ${OPEN} AND f.created_at < $3)::int AS open,
              count(f.id) FILTER (WHERE ${OPEN} AND f.created_at < $3 AND f.severity = 'critical')::int AS open_critical,
              count(f.id) FILTER (WHERE ${OPEN} AND f.created_at < $3 AND f.severity = 'high')::int AS open_high
         FROM projects p LEFT JOIN findings f ON f.project_id = p.id AND ${COUNTED}
        WHERE $2::date <= $3::date AND p.archived_at IS NULL AND ($1::uuid IS NULL)${opts.aiOnly ? ' AND NOT p.ai_opt_out' : ''}
        GROUP BY p.id ORDER BY open_critical DESC, open_high DESC, open DESC, p.slug LIMIT 50`)
  const modules = await readModulesState(getConfig().modulesStateFile).catch(() => null)
  const veille = projectId ? undefined : await veilleWeeks(db, period, end, locale, opts)
  return {
    schema: 'scanoria-monthly-report/1',
    period,
    period_end: end,
    scope: projectId ? 'project' : 'global',
    project,
    locale,
    findings: {
      new_by_severity: counts(newRows),
      fixed_by_severity: counts(fixedRows),
      previous: { new_total: prevTotals.new_total, fixed_total: prevTotals.fixed_total },
      open_by_severity: counts(openRows),
      open_age: { lt30: age.lt30, d30_90: age.d30_90, gt90: age.gt90 },
      secrets_to_revoke: age.secrets,
    },
    fix_delay_days: { count: delay.count, median: delay.median, p90: delay.p90 },
    exceptions: { active: exc.active, expiring_30d: exc.expiring, requested: exc.requested },
    coverage: { scans_with_gaps: withGaps, gaps_by_kind: Object.fromEntries(gaps.map(g => [g.kind, g.n])) },
    scans: { total: scans.total, done: scans.done, error: scans.error, cancelled: scans.cancelled, avg_duration_s: scans.avg, failed_modules: failedModules },
    feeds: (modules?.feeds ?? []).slice(0, 30).map(f => ({ id: f.id, status: f.status, updated_at: f.updated_at ?? null })).sort((a, b) => a.id.localeCompare(b.id)),
    projects,
    ...(veille ? { veille } : {}),
  }
}

const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

/**
 * Semaines de veille (W18) qui commencent dans [period, end[ : faits de la
 * ligne et titre du résumé IA dans la langue du rapport, sinon l'autre, si
 * le connecteur est actif (aiNotes). Vue de l'IA (aiOnly) : faits recalculés
 * sans les projets « aucun envoi à l'IA », jamais un texte déjà rédigé par
 * l'IA.
 */
async function veilleWeeks(db: Queryable, period: string, end: string, locale: 'fr' | 'en', opts: BuildOptions): Promise<MonthlyVeilleWeek[]> {
  const { rows } = await db.query<{ id: string, week: string, period_start: Date, period_end: Date, data: DigestData | null, summary: { headline?: unknown, model?: unknown, digest?: unknown } | null }>(
    `SELECT d.id::text, d.week, d.period_start, d.period_end, d.data,
            CASE WHEN $3 THEN (
              SELECT jsonb_build_object('headline', t.output->>'headline', 'model', t.model, 'digest', t.model_digest)
                FROM ai_tasks t
               WHERE t.kind = 'summarize-veille' AND t.subject_type = 'digest' AND t.subject_id = d.id::text
                 AND t.status = 'done' AND jsonb_typeof(t.output->'headline') = 'string'
               ORDER BY (t.locale = $4) DESC, t.finished_at DESC LIMIT 1) END AS summary
       FROM veille_digests d
      WHERE d.period_start >= $1::date AND d.period_start < $2::date
      ORDER BY d.period_start LIMIT 6`, [period, end, opts.aiNotes === true && !opts.aiOnly, locale])
  const out: MonthlyVeilleWeek[] = []
  for (const r of rows) {
    const stale = Array.isArray(r.data?.facts?.stale_sources) ? r.data.facts.stale_sources.filter((x): x is string => typeof x === 'string') : []
    const d = opts.aiOnly ? await buildDigestData(db, r.period_start, r.period_end, r.week, { aiOnly: true, staleSources: stale }) : r.data
    const f = (d?.facts ?? {}) as Partial<DigestData['facts']>
    const s = r.summary
    out.push({
      week: r.week,
      period_start: r.period_start.toISOString(),
      advisories_new: num(f.advisories_new),
      advisories_new_high_risk: num(f.advisories_new_high_risk),
      alerts: num(f.alerts),
      fixed: num(f.fixed),
      open_high_risk: num(f.open_high_risk),
      stale_sources: stale.slice(0, 20),
      top: (Array.isArray(d?.top) ? d.top : []).map(a => a.key).filter((k): k is string => typeof k === 'string').slice(0, 3),
      summary: s && typeof s.headline === 'string' ? { headline: s.headline, model: typeof s.model === 'string' ? s.model : '?', digest: typeof s.digest === 'string' ? s.digest : null } : null,
    })
  }
  return out
}

export function total(c: SeverityCounts): number {
  return SEVERITIES.reduce((n, s) => n + c[s], 0)
}

/** Entrée de la tâche IA I20 : agrégats seulement (nombres, projets, modules, types de trou). */
export interface MonthlyAiInput {
  period: string
  scope: 'global' | 'project'
  project: string | null
  findings: MonthlyData['findings']
  fix_delay_days: MonthlyData['fix_delay_days']
  exceptions: MonthlyData['exceptions']
  coverage: MonthlyData['coverage']
  scans: MonthlyData['scans']
  feeds: { id: string, status: string, age_days: number | null }[]
  projects: { slug: string, new: number, fixed: number, open: number, open_critical: number, open_high: number }[]
  /** 1.3.6 (W18) : faits de veille par semaine, sans texte IA (rapport global). */
  veille?: Omit<MonthlyVeilleWeek, 'summary' | 'period_start'>[]
}

export function aiInputOf(d: MonthlyData): MonthlyAiInput {
  const end = Date.parse(`${d.period_end}T00:00:00Z`)
  return {
    period: d.period,
    scope: d.scope,
    project: d.project?.slug ?? null,
    findings: d.findings,
    fix_delay_days: d.fix_delay_days,
    exceptions: d.exceptions,
    coverage: d.coverage,
    scans: d.scans,
    feeds: d.feeds.map(f => ({ id: f.id, status: f.status, age_days: f.updated_at ? Math.max(0, Math.floor((end - Date.parse(f.updated_at)) / 86_400_000)) : null })),
    projects: d.projects.filter(p => !p.ai_opt_out).slice(0, 15).map(p => ({ slug: p.slug, new: p.new, fixed: p.fixed, open: p.open, open_critical: p.open_critical, open_high: p.open_high })),
    ...(d.veille?.length ? { veille: d.veille.map(({ summary: _s, period_start: _p, ...w }) => w) } : {}),
  }
}
