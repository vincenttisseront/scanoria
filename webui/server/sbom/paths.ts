// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemin d'introduction d'un composant vulnérable : depuis l'application
// (racine du SBOM) jusqu'au composant d'un résultat de dépendance, par les
// liens « parent dépend de enfant » de sbom_edges. Lecture seule, bornée :
// ancêtres, chemins et nœuds renvoyés sont plafonnés. Sans graphe (SBOM
// ingéré avant la migration 028, ou document sans dependencies[]), seul le
// caractère direct ou transitif du composant est rendu.

import type { Queryable } from '../utils/db'
import { byCodePoint, PURL_TYPE } from '../findings/correlation'

/** Ancêtres explorés au plus depuis le composant. */
export const MAX_ANCESTORS = 2000
/** Chemins renvoyés au plus, du plus court au plus long. */
export const MAX_PATHS = 8
/** Profondeur maximale d'un chemin (liens). */
export const MAX_DEPTH = 16

export interface PathNode {
  purl: string
  name: string
  version: string | null
  direct: boolean | null
  /** Composant visé par le résultat. */
  target: boolean
}

export interface FindingPaths {
  /** ok : chemins calculés ; sinon la raison de leur absence. */
  state: 'ok' | 'no-package' | 'no-sbom' | 'not-in-sbom' | 'no-graph'
  scan: { id: string, number: number } | null
  /** Composants trouvés pour le paquet du résultat (plusieurs versions possibles). */
  targets: PathNode[]
  /** Nœuds des chemins renvoyés, cibles comprises (la racine n'en fait pas partie). */
  nodes: PathNode[]
  /** Chaque chemin va d'une dépendance directe (ou sans parent connu) jusqu'à la cible. */
  paths: string[][]
  /** Têtes de chemin transitives dont le parent n'est pas connu dans le graphe (lien absent du SBOM). */
  unknown_parent: string[]
  /** La version du résultat n'est pas dans le SBOM : composants de même nom, autre version. */
  version_mismatch: boolean
  /** Chemins distincts trouvés au total (plafonné), pour « N autres chemins ». */
  total_paths: number
  /** Le graphe a été tronqué (ancêtres, profondeur ou document). */
  truncated: boolean
}

interface Pkg { ecosystem?: unknown, name?: unknown, version?: unknown }

/** Nom comparable : minuscules ; PyPI ramené à « - » (PEP 503) ; Maven « groupe:artefact ». */
export function comparableName(type: string, name: string): string {
  let n = name.trim().toLowerCase()
  if (type === 'pypi') n = n.replace(/[-_.]+/g, '-')
  if (type === 'maven') n = n.replace('/', ':')
  return n
}

const EMPTY = (state: FindingPaths['state'], scan: FindingPaths['scan'] = null): FindingPaths =>
  ({ state, scan, targets: [], nodes: [], paths: [], unknown_parent: [], version_mismatch: false, total_paths: 0, truncated: false })

/**
 * Chemins les plus courts, de la cible vers le haut : un chemin s'arrête sur
 * une dépendance directe, ou sur un composant sans parent connu. Parcours en
 * largeur sur des chemins simples, borné en profondeur et en expansions.
 */
export function shortestPaths(
  targets: string[], parents: Map<string, string[]>, isDirect: (p: string) => boolean | null, limit = MAX_PATHS,
): { paths: string[][], total: number, truncated: boolean } {
  const found: string[][] = []
  let total = 0
  let truncated = false
  let queue: string[][] = targets.map(t => [t])
  let expansions = 0
  while (queue.length && total < limit * 8) {
    const next: string[][] = []
    for (const path of queue) {
      const head = path[0]!
      const ups = (parents.get(head) ?? []).filter(p => !path.includes(p))
      if (isDirect(head) === true || !ups.length) {
        total++
        if (found.length < limit) found.push(path)
        continue
      }
      if (path.length > MAX_DEPTH) {
        truncated = true
        continue
      }
      for (const p of ups) {
        if (++expansions > 20_000) {
          truncated = true
          break
        }
        next.push([p, ...path])
      }
    }
    queue = next
    if (expansions > 20_000) break
  }
  if (queue.length) truncated = true
  return { paths: found, total, truncated }
}

export async function findingPaths(db: Queryable, findingId: string): Promise<FindingPaths | null> {
  const f = await db.query<{ project_id: string, package: Pkg | null, last_scan_id: string | null }>(
    'SELECT project_id::text, package, last_scan_id::text FROM findings WHERE id = $1', [findingId])
  const row = f.rows[0]
  if (!row) return null
  const pkg = row.package
  if (!pkg || typeof pkg.name !== 'string' || !pkg.name.trim()) return EMPTY('no-package')
  const eco = typeof pkg.ecosystem === 'string' ? pkg.ecosystem.trim().toLowerCase() : ''
  const type = PURL_TYPE[eco] ?? null
  const version = typeof pkg.version === 'string' && pkg.version ? pkg.version : null

  // SBOM : celui de la dernière analyse où le résultat est vu, sinon le plus récent du projet.
  const s = await db.query<{ id: string, number: number, edges: number | null, edges_truncated: boolean | null }>(
    `SELECT s.id::text, s.number, (s.coverage -> 'sbom' ->> 'edges')::int AS edges,
            (s.coverage -> 'sbom' ->> 'edges_truncated')::boolean AS edges_truncated
       FROM scans s
      WHERE s.project_id = $1 AND EXISTS (SELECT 1 FROM sbom_components c WHERE c.scan_id = s.id)
      ORDER BY (s.id = $2::uuid) DESC, s.finished_at DESC NULLS LAST, s.number DESC
      LIMIT 1`, [row.project_id, row.last_scan_id])
  const scan = s.rows[0]
  if (!scan) return EMPTY('no-sbom')
  const scanRef = { id: scan.id, number: scan.number }

  // Correspondance exacte en base : nom normalisé (PyPI) ou en minuscules, même écosystème s'il est connu.
  const cands = await db.query<{ purl: string, ecosystem: string, name: string, version: string | null, direct: boolean | null }>(
    `SELECT purl, ecosystem, name, version, direct FROM sbom_components
      WHERE scan_id = $1 AND ($2::text IS NULL OR ecosystem = $2)
        AND (CASE WHEN ecosystem = 'pypi' THEN regexp_replace(lower(name), '[-_.]+', '-', 'g')
                  WHEN ecosystem = 'maven' THEN replace(lower(name), '/', ':') ELSE lower(name) END) = ANY($3::text[])
      ORDER BY purl LIMIT 50`,
    [scan.id, type, [...new Set([comparableName('', pkg.name), comparableName('pypi', pkg.name), comparableName('maven', pkg.name)])]])
  const sameVersion = version ? cands.rows.filter(c => c.version === version) : cands.rows
  const versionMismatch = !!version && !sameVersion.length && cands.rows.length > 0
  const targets = sameVersion.length ? sameVersion : cands.rows
  if (!targets.length) return EMPTY('not-in-sbom', scanRef)
  const targetNodes: PathNode[] = targets.map(c => ({ purl: c.purl, name: c.name, version: c.version, direct: c.direct, target: true }))
  const base = { scan: scanRef, targets: targetNodes, version_mismatch: versionMismatch }

  // Ancêtres niveau par niveau, arrêtés à MAX_ANCESTORS et MAX_DEPTH.
  const parents = new Map<string, string[]>()
  const seen = new Set(targets.map(t => t.purl))
  let frontier = [...seen]
  let truncated = !!scan.edges_truncated
  for (let depth = 0; frontier.length && depth < MAX_DEPTH; depth++) {
    const r = await db.query<{ parent_purl: string, child_purl: string }>(
      'SELECT parent_purl, child_purl FROM sbom_edges WHERE scan_id = $1 AND child_purl = ANY($2::text[])', [scan.id, frontier])
    const next: string[] = []
    for (const e of r.rows) {
      const list = parents.get(e.child_purl)
      if (list) list.push(e.parent_purl)
      else parents.set(e.child_purl, [e.parent_purl])
      if (!seen.has(e.parent_purl)) {
        if (seen.size >= MAX_ANCESTORS) {
          truncated = true
          continue
        }
        seen.add(e.parent_purl)
        next.push(e.parent_purl)
      }
    }
    frontier = next
    if (depth === MAX_DEPTH - 1 && frontier.length) truncated = true
  }
  if (!(scan.edges ?? 0) && !parents.size) {
    return { ...base, state: 'no-graph', nodes: targetNodes, paths: targetNodes.filter(t => t.direct === true).map(t => [t.purl]),
      unknown_parent: [], total_paths: 0, truncated: false }
  }
  // Un parent coupé par la borne n'est pas exploré : il ne doit pas passer pour une tête de chemin.
  for (const [child, list] of parents) parents.set(child, [...new Set(list.filter(p => seen.has(p)))].sort(byCodePoint))
  const info = await db.query<{ purl: string, name: string, version: string | null, direct: boolean | null }>(
    'SELECT purl, name, version, direct FROM sbom_components WHERE scan_id = $1 AND purl = ANY($2::text[])', [scan.id, [...seen]])
  const byPurl = new Map(info.rows.map(r => [r.purl, r]))
  const sp = shortestPaths(targets.map(t => t.purl), parents, p => byPurl.get(p)?.direct ?? null)
  truncated = truncated || sp.truncated
  const targetSet = new Set(targets.map(t => t.purl))
  const used = new Set(sp.paths.flat())
  const nodes: PathNode[] = [...used].sort(byCodePoint).map((p) => {
    const c = byPurl.get(p)
    return { purl: p, name: c?.name ?? p, version: c?.version ?? null, direct: c?.direct ?? null, target: targetSet.has(p) }
  })
  const unknown = [...new Set(sp.paths.map(p => p[0]!).filter(h => byPurl.get(h)?.direct === false))].sort(byCodePoint)
  return { ...base, state: 'ok', nodes, paths: sp.paths, unknown_parent: unknown, total_paths: sp.total, truncated }
}
