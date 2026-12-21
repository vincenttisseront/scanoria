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
import type { AttackEntry } from './paths'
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
  /** P3 : chaînes toxiques de l'analyse, par chaîne (résultats ouverts). */
  chains: { chain: string, count: number }[]
  findings: { id: string, title: string, severity: string, category: string, path: string | null, score: number | null, zones: string[], chains: string[] }[]
}

export async function criticalView(db: Queryable, projectId: string): Promise<CriticalView> {
  const r = await db.query<{ scan_id: string, scan_number: number, commit_sha: string | null, computed_at: string, truncated: boolean, counts: Record<CriticalZone, number>, coverage: CriticalCoverage }>(
    `SELECT c.scan_id, s.number AS scan_number, s.commit_sha, ${TS('c.computed_at')} AS computed_at, c.truncated, c.counts, c.coverage
       FROM critical_runs c JOIN scans s ON s.id = c.scan_id
      WHERE c.project_id = $1
      ORDER BY c.computed_at DESC, s.number DESC LIMIT 1`, [projectId])
  const run = r.rows[0] ?? null
  if (!run) return { run: null, zones: [], chains: [], findings: [] }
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
  const open = `(${EFFECTIVE_STATUS}) IN ('new', 'confirmed')`
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const c = await db.query<{ chain: string, count: number }>(
    `SELECT cc.chain, count(*)::int AS count FROM critical_chains cc JOIN findings f ON f.id = cc.finding_id
      WHERE cc.scan_id = $1 AND f.project_id = $2 AND ${open} GROUP BY 1 ORDER BY 1`, [run.scan_id, projectId])
  // P3 : un résultat porteur d'une chaîne passe avant les autres, quel que soit son score.
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const f = await db.query<CriticalView['findings'][number]>(
    `SELECT f.id, f.title, f.severity, f.category, f.path, fc.score, fc.zones,
            ARRAY(SELECT cc.chain FROM critical_chains cc WHERE cc.scan_id = fc.scan_id AND cc.finding_id = f.id ORDER BY cc.chain) AS chains
       FROM finding_criticality fc JOIN findings f ON f.id = fc.finding_id
      WHERE fc.scan_id = $1 AND f.project_id = $2 AND ${open}
        AND (fc.score >= 2 OR EXISTS (SELECT 1 FROM critical_chains cc WHERE cc.scan_id = fc.scan_id AND cc.finding_id = f.id))
      ORDER BY EXISTS (SELECT 1 FROM critical_chains cc WHERE cc.scan_id = fc.scan_id AND cc.finding_id = f.id) DESC,
               fc.score DESC NULLS LAST,
               CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, f.id
      LIMIT $3`, [run.scan_id, projectId, VIEW_FINDINGS])
  return { run, zones, chains: c.rows, findings: f.rows }
}

export interface FindingAttackPaths {
  /** Analyse dont viennent les chemins (dernière analyse du résultat), ou null sans calcul. */
  scan_id: string | null
  coverage: { graph: boolean, entries: number, truncated: boolean } | null
  paths: { rank: number, kind: 'sink' | 'dependency', entry: AttackEntry, chain: string[], target: string }[]
  /** P3 : chaînes toxiques portées par le résultat dans cette analyse. */
  chains: { chain: string, evidence: Record<string, unknown> }[]
}

/** P2 : chemins d'attaque d'un résultat dans sa dernière analyse ; null si le résultat n'existe pas. */
export async function findingAttackPaths(db: Queryable, findingId: string): Promise<FindingAttackPaths | null> {
  const f = await db.query<{ scan_id: string | null, coverage: CriticalCoverage | null }>(
    `SELECT c.scan_id, c.coverage FROM findings f LEFT JOIN critical_runs c ON c.scan_id = f.last_scan_id
      WHERE f.id = $1`, [findingId])
  const row = f.rows[0]
  if (!row) return null
  if (!row.scan_id) return { scan_id: null, coverage: null, paths: [], chains: [] }
  const [p, c] = await Promise.all([
    db.query<FindingAttackPaths['paths'][number]>(
      `SELECT rank, kind, entry, chain, target FROM critical_paths
        WHERE scan_id = $1 AND finding_id = $2 ORDER BY rank`, [row.scan_id, findingId]),
    db.query<FindingAttackPaths['chains'][number]>(
      `SELECT chain, evidence FROM critical_chains WHERE scan_id = $1 AND finding_id = $2 ORDER BY chain`, [row.scan_id, findingId]),
  ])
  return { scan_id: row.scan_id, coverage: row.coverage?.paths ?? null, paths: p.rows, chains: c.rows }
}
