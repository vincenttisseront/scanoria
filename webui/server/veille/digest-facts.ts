// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.6 (W18) : faits d'une semaine de veille, calculés SANS IA (voir
// digest.ts). Sans file IA ni notification : la tâche IA summarize-veille
// recalcule ici sa vue au moment de l'envoi, sans les projets passés en
// « aucun envoi à l'IA » depuis la création du résumé.

import type { Queryable } from '../utils/db'
import { ALERT_REASONS, alertReasons, groupByAliases, type AlertReason } from '#shared/veille'
import { OPEN_VULN_SQL, findingEcosystem, findingIds, veilleColumns, veilleFrom, type VeilleFindingRow } from './findings'
import type { DigestAdvisory, DigestData } from './digest-input'

/** Avis de la semaine détaillés (les plus risqués d'abord). */
export const DIGEST_TOP = 10
/** Résultats ouverts lus au plus pour regrouper les avis (au-delà, les faits sont marqués partiels). */
const MAX_ROWS = 5000
const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')

function maxOf(vals: (number | null)[]): number | null {
  return vals.reduce<number | null>((a, v) => (v === null ? a : a === null ? v : Math.max(a, v)), null)
}

function advisoryOf(key: string, rows: VeilleFindingRow[]): DigestAdvisory {
  const top = [...rows].sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0) || a.id.localeCompare(b.id))[0]!
  const risk = new Set<AlertReason>()
  for (const f of rows) for (const r of alertReasons(f)) risk.add(r)
  const projects = new Map<string, { slug: string, name: string }>()
  for (const f of rows) projects.set(f.project_id, { slug: f.project_slug, name: f.project_name })
  const components = new Set<string>()
  for (const f of rows) {
    if (!f.package?.name) continue
    const eco = findingEcosystem(f)
    components.add(`${eco ? `${eco}/` : ''}${f.package.name}${f.package.version ? `@${f.package.version}` : ''}`)
  }
  return {
    key,
    title: top.title.slice(0, 300),
    severity: top.severity,
    risk: ALERT_REASONS.filter(r => risk.has(r)),
    kev: rows.some(f => f.kev),
    maturity: maxOf(rows.map(f => f.maturity)),
    threat: maxOf(rows.map(f => f.threat)),
    project_count: projects.size,
    projects: [...projects.values()].sort((a, b) => a.name.localeCompare(b.name, 'en')).slice(0, 5),
    components: [...components].sort((a, b) => a.localeCompare(b, 'en')).slice(0, 3),
  }
}

export interface BuildDigestOptions {
  /** Vue envoyée à l'IA : les projets « aucun envoi à l'IA » en sont absents. */
  aiOnly?: boolean
  /** Bases de la veille trop anciennes (noms), lues par l'appelant (W19). */
  staleSources?: string[]
}

/** Faits de la semaine [start, end[, calculés sans IA. */
export async function buildDigestData(db: Queryable, start: Date, end: Date, week: string, opts: BuildDigestOptions = {}): Promise<DigestData> {
  const optOut = opts.aiOnly ? ' AND NOT p.ai_opt_out' : ''
  const r = await db.query<VeilleFindingRow>(
    `SELECT ${veilleColumns()} ${veilleFrom()} WHERE ${OPEN_VULN_SQL}${optOut}
      ORDER BY f.created_at DESC, f.id LIMIT ${MAX_ROWS + 1}`, [null, []])
  const truncated = r.rows.length > MAX_ROWS
  const rows = r.rows.slice(0, MAX_ROWS)
  const groups = groupByAliases(rows, findingIds)
  const inWeek = (d: Date) => d.getTime() >= start.getTime() && d.getTime() < end.getTime()
  // Un avis est « de la semaine » s'il est apparu dans nos projets pendant la semaine (premier résultat ouvert).
  const fresh = groups.filter(g => inWeek(new Date(Math.min(...g.items.map(f => f.first_seen_at.getTime())))))
  const isHigh = (items: VeilleFindingRow[]) => items.some(f => alertReasons(f).length > 0)
  const top = fresh.map(g => advisoryOf(g.key, g.items))
  top.sort((a, b) => b.risk.length - a.risk.length || (b.threat ?? -1) - (a.threat ?? -1)
    || (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0) || b.project_count - a.project_count || a.key.localeCompare(b.key, 'en'))
  const touched = new Set(fresh.flatMap(g => g.items.map(f => f.project_id)))

  const alerts = await db.query<{ reason: AlertReason, n: number, total: number }>(
    `WITH a AS (SELECT a.reasons FROM veille_alerts a JOIN projects p ON p.id = a.project_id
                 WHERE NOT a.baseline AND a.alerted_at >= $1 AND a.alerted_at < $2 AND p.archived_at IS NULL${optOut})
     SELECT r AS reason, count(*)::int AS n, (SELECT count(*)::int FROM a) AS total FROM a, unnest(a.reasons) r GROUP BY r`, [start, end])
  const byReason = Object.fromEntries(ALERT_REASONS.map(x => [x, 0])) as Record<AlertReason, number>
  for (const x of alerts.rows) if ((ALERT_REASONS as readonly string[]).includes(x.reason)) byReason[x.reason] = x.n
  const fixed = (await db.query<{ n: number, a: number }>(
    `SELECT count(*)::int AS n, count(DISTINCT f.rule_id)::int AS a FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE p.archived_at IS NULL${optOut} AND cardinality(f.vuln_ids) > 0 AND f.category IN ('sca', 'container', 'sbom')
        AND f.status = 'fixed' AND f.status_at >= $1 AND f.status_at < $2`, [start, end])).rows[0]!
  const withdrawn = (await db.query<{ n: number }>(
    `SELECT count(DISTINCT w.advisory_id)::int AS n FROM advisories_withdrawn w
      WHERE w.withdrawn_at >= $1 AND w.withdrawn_at < $2
        AND EXISTS (SELECT 1 FROM findings f JOIN projects p ON p.id = f.project_id
                     WHERE p.archived_at IS NULL${optOut} AND (f.rule_id = w.advisory_id OR f.vuln_ids && (w.aliases || w.advisory_id)))`, [start, end])).rows[0]!

  return {
    schema: 'scanoria-veille-digest/1',
    week,
    period_start: iso(start),
    period_end: iso(end),
    facts: {
      advisories_new: fresh.length,
      advisories_new_high_risk: fresh.filter(g => isHigh(g.items)).length,
      projects_touched: touched.size,
      alerts: alerts.rows[0]?.total ?? 0,
      alerts_by_reason: byReason,
      fixed: fixed.n,
      fixed_advisories: fixed.a,
      open_advisories: groups.length,
      open_high_risk: groups.filter(g => isHigh(g.items)).length,
      withdrawn: withdrawn.n,
      stale_sources: (opts.staleSources ?? []).slice(0, 20),
    },
    top: top.slice(0, DIGEST_TOP),
    truncated,
  }
}
