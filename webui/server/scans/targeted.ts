// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.0 (W1, docs/VEILLE.md) : re-corrélation ciblée. La base OSV est mise à
// jour chaque heure ; la re-corrélation générale (recorrelate.ts) reste au plus
// quotidienne. Entre-temps, chaque avis nouveau, modifié ou retiré importé
// (advisory_events) est rapproché des composants du dernier SBOM de chaque
// projet : seuls les projets qui utilisent un paquet touché reçoivent une
// re-corrélation, sans attendre le lendemain. Rapprochement par écosystème et
// nom de paquet seulement (la version est jugée par les scanners) ; rien n'est
// envoyé hors de l'appliance.

import type pg from 'pg'
import { comparableName } from '../sbom/paths'
import { readModulesState } from '../utils/catalog'
import { readPlanCatalog } from './plan'
import { enqueueRecorrelation, latestSbomScans, recorrelationPlan } from './recorrelate'

/** Écosystème OSV → type de purl (sbom_components.ecosystem). */
export const OSV_TO_PURL: Record<string, string> = {
  'npm': 'npm', 'PyPI': 'pypi', 'Go': 'golang', 'Maven': 'maven', 'crates.io': 'cargo', 'NuGet': 'nuget',
  'RubyGems': 'gem', 'Packagist': 'composer', 'GitHub Actions': 'github', 'Hex': 'hex', 'Pub': 'pub',
  'SwiftURL': 'swift', 'Hackage': 'hackage', 'CRAN': 'cran',
}
const MAX_EVENTS = 5000
/** Un événement qui n'a pas pu être rapproché (aucun module SCA) est abandonné après ce délai. */
const GIVE_UP_MS = 7 * 86_400_000

/** Paires (type de purl, nom comparable) des paquets touchés par une liste d'événements. */
export function touchedPackages(events: { ecosystem: string, packages: string[] }[]): { types: string[], names: string[] } {
  const seen = new Set<string>()
  const types: string[] = []
  const names: string[] = []
  for (const e of events) {
    const type = OSV_TO_PURL[e.ecosystem]
    if (!type) continue
    for (const p of e.packages) {
      const name = comparableName(type, p)
      const k = `${type}\u0000${name}`
      if (seen.has(k)) continue
      seen.add(k)
      types.push(type)
      names.push(name)
    }
  }
  return { types, names }
}

/**
 * Une passe (scanoria-worker, avec la re-corrélation générale) : événements non
 * rapprochés → projets touchés → re-corrélations en file. Renvoie le nombre d'analyses.
 */
export async function runTargetedRecorrelation(pool: pg.Pool, paths: { modulesStateFile: string, catalogIndexFile: string }, now = new Date(), log: (m: string) => void = console.log): Promise<number> {
  const ev = await pool.query<{ id: string, ecosystem: string, packages: string[], imported_at: Date }>(
    `SELECT id::text, ecosystem, packages, imported_at FROM advisory_events
      WHERE matched_at IS NULL AND change <> 'removed' ORDER BY id LIMIT $1`, [MAX_EVENTS])
  if (!ev.rows.length) return 0
  const ids = ev.rows.map(r => r.id)
  const state = await readModulesState(paths.modulesStateFile)
  const ready = state.available && recorrelationPlan({ installed: state.modules, catalog: await readPlanCatalog(paths.catalogIndexFile) }).modules.length > 0
  if (!ready) {
    // Gardés pour plus tard, sauf les trop anciens : la re-corrélation générale les couvrira.
    const old = ev.rows.filter(r => now.getTime() - r.imported_at.getTime() > GIVE_UP_MS).map(r => r.id)
    if (old.length) await pool.query('UPDATE advisory_events SET matched_at = $2 WHERE id = ANY ($1::bigint[])', [old, now])
    return 0
  }
  const { types, names } = touchedPackages(ev.rows)
  let n = 0
  if (types.length) {
    const latest = await latestSbomScans(pool)
    const scanIds = latest.map(s => s.scan_id)
    const hit = scanIds.length
      ? await pool.query<{ scan_id: string }>(
          `SELECT DISTINCT c.scan_id::text FROM sbom_components c
             JOIN unnest($2::text[], $3::text[]) AS w(type, name) ON w.type = c.ecosystem
              AND w.name = CASE WHEN c.ecosystem = 'pypi' THEN regexp_replace(lower(c.name), '[-_.]+', '-', 'g') ELSE lower(c.name) END
            WHERE c.scan_id = ANY ($1::uuid[])`, [scanIds, types, names])
      : { rows: [] as { scan_id: string }[] }
    const touched = new Set(hit.rows.map(r => r.scan_id))
    for (const s of latest) {
      if (!touched.has(s.scan_id)) continue
      if (await enqueueRecorrelation(pool, { projectId: s.project_id, sourceScanId: s.scan_id, feeds: ['osv-db'] })) n++
    }
  }
  await pool.query('UPDATE advisory_events SET matched_at = $2 WHERE id = ANY ($1::bigint[])', [ids, now])
  if (n) log(`targeted recorrelation: ${n} scan(s) queued after ${ids.length} OSV advisory change(s)`)
  return n
}
