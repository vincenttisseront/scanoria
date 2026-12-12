// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) : vue « Chemin critique » d'un projet, en lecture seule. Dernier
// calcul (critical_runs), fichiers et dépendances par zone (bornés pour
// l'affichage), couverture des index, et résultats ouverts les plus critiques
// de cette analyse.

import type { Queryable } from '../utils/db'
import { CRITICAL_ZONES, type CriticalZone } from '#shared/critical'
import type { CriticalCoverage } from './compute'
import { EFFECTIVE_STATUS } from '../findings/triage'

/** Éléments affichés par zone ; le décompte complet est dans counts. */
export const VIEW_ITEMS_PER_ZONE = 100
export const VIEW_FINDINGS = 20

const TS = (c: string) => `to_char(${c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export interface CriticalItem {
  path: string | null
  purl: string | null
  signal: string
  source: 'auto' | 'config'
}

export interface CriticalView {
  run: {
    scan_id: string
    scan_number: number
    commit_sha: string | null
    computed_at: string
    truncated: boolean
    counts: Record<CriticalZone, number>
    coverage: CriticalCoverage
  } | null
  zones: { zone: CriticalZone, count: number, items: CriticalItem[] }[]
  findings: { id: string, title: string, severity: string, category: string, path: string | null, score: number, zones: string[] }[]
}

export async function criticalView(db: Queryable, projectId: string): Promise<CriticalView> {
  const r = await db.query<{ scan_id: string, scan_number: number, commit_sha: string | null, computed_at: string, truncated: boolean, counts: Record<CriticalZone, number>, coverage: CriticalCoverage }>(
    `SELECT c.scan_id, s.number AS scan_number, s.commit_sha, ${TS('c.computed_at')} AS computed_at, c.truncated, c.counts, c.coverage
       FROM critical_runs c JOIN scans s ON s.id = c.scan_id
      WHERE c.project_id = $1
      ORDER BY c.computed_at DESC, s.number DESC LIMIT 1`, [projectId])
  const run = r.rows[0] ?? null
  if (!run) return { run: null, zones: [], findings: [] }
  const items = await db.query<CriticalItem & { zone: CriticalZone }>(
    `SELECT zone, path, purl, signal, source FROM (
       SELECT zone, path, purl, signal, source,
              row_number() OVER (PARTITION BY zone ORDER BY source DESC, COALESCE(path, purl)) AS rn
         FROM critical_zones WHERE scan_id = $1) z
      WHERE rn <= $2 ORDER BY zone, rn`, [run.scan_id, VIEW_ITEMS_PER_ZONE])
  const zones = CRITICAL_ZONES.map(zone => ({
    zone,
    count: Number(run.counts?.[zone] ?? 0),
    items: items.rows.filter(i => i.zone === zone).map(({ zone: _z, ...i }) => i),
  }))
  const f = await db.query<CriticalView['findings'][number]>(
    `SELECT f.id, f.title, f.severity, f.category, f.path, fc.score, fc.zones
       FROM finding_criticality fc JOIN findings f ON f.id = fc.finding_id
      WHERE fc.scan_id = $1 AND f.project_id = $2 AND fc.score >= 2 AND (${EFFECTIVE_STATUS}) IN ('new', 'confirmed')
      ORDER BY fc.score DESC,
               CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, f.id
      LIMIT $3`, [run.scan_id, projectId, VIEW_FINDINGS])
  return { run, zones, findings: f.rows }
}
