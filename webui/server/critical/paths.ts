// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P2 (1.2) : chemins d'attaque d'une analyse. Relie une ENTRÉE (route HTTP
// relevée par surface-index) à un résultat :
//   - « sink » : le fichier d'un résultat SAST est atteint depuis le fichier
//     de la route par le graphe des imports internes (reach-index 1.1.0) ;
//   - « dependency » : un fichier ainsi atteint importe le composant d'un
//     résultat de dépendance (SCA).
// Calcul déterministe, sans IA ni exécution, sur les seuls index du runner.
// Un chemin est une PRÉSOMPTION statique (le fichier est importé, pas
// forcément la fonction appelée) : il éclaire le tri, ne change ni la gravité,
// ni le score, ni le verdict. Sans graphe d'imports, seuls les résultats du
// fichier même de la route ont un chemin (coverage.graph = false).

import type { ReachIndex } from '../ai/reach'
import { moduleMatches } from '../ai/reach-context'
import type { SurfaceData } from '../surface/parse'
import type { FindingInput } from './compute'

export const MAX_HOPS = 8
export const MAX_PATHS_PER_FINDING = 3
export const MAX_ENTRY_FILES = 200
export const MAX_FINDINGS = 5000
export const MAX_IMPORTERS = 50
/** Nœuds visités au total par les parcours : au-delà, le calcul s'arrête et se dit incomplet. */
export const MAX_VISITS = 1_000_000

export type AttackAuth = 'seen' | 'not-seen' | null

export interface AttackEntry {
  method: string
  route: string
  file: string
  line: number
  framework: string
  auth: AttackAuth
  /** Autres routes du même fichier, comptées seulement. */
  others: number
}

export interface AttackPath {
  finding_id: string
  rank: number
  kind: 'sink' | 'dependency'
  entry: AttackEntry
  /** Fichiers traversés, du fichier de la route au fichier visé, inclus. */
  chain: string[]
  /** Fichier visé (sink) ou nom du composant (dependency). */
  target: string
}

export interface AttackCoverage {
  /** Graphe des imports internes disponible (reach-index ≥ 1.1.0). */
  graph: boolean
  /** Routes relevées par surface-index. */
  entries: number
  truncated: boolean
}

export interface AttackInput {
  surface: SurfaceData | null
  reach: ReachIndex | null
  findings: FindingInput[]
}

const SINK_CATEGORIES = new Set(['sast'])
const DEP_CATEGORIES = new Set(['sca', 'sbom'])
const byText = (a: string, b: string): number => a.localeCompare(b, 'en')
// eslint-disable-next-line no-control-regex
const CTRL = /[\u0000-\u001F\u007F]/
/** Chemin sans caractère de contrôle (un nom de fichier peut contenir un saut de ligne). */
const safePath = (p: string) => p.length <= 1024 && !CTRL.test(p)
const norm = (p: string) => p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
const authRank = (a: AttackAuth) => (a === 'not-seen' ? 0 : a === null ? 1 : 2)

/** Route représentative de chaque fichier : celle sans garde visible d'abord. */
function entryFiles(surface: SurfaceData | null): Map<string, AttackEntry> {
  const byFile = new Map<string, AttackEntry>()
  for (const r of surface?.routes ?? []) {
    if (!safePath(r.file)) continue
    const file = norm(r.file)
    const auth: AttackAuth = r.auth ?? null
    const cur = byFile.get(file)
    if (!cur) {
      byFile.set(file, { method: r.method, route: r.path, file, line: r.line, framework: r.framework, auth, others: 0 })
      continue
    }
    cur.others++
    if (authRank(auth) < authRank(cur.auth)) Object.assign(cur, { method: r.method, route: r.path, line: r.line, framework: r.framework, auth })
  }
  return byFile
}

/** Distances et prédécesseurs depuis un fichier d'entrée, profondeur bornée. */
function bfs(start: string, adj: Map<string, string[]>): Map<string, string | null> {
  const parent = new Map<string, string | null>([[start, null]])
  let frontier = [start]
  for (let depth = 0; depth < MAX_HOPS && frontier.length; depth++) {
    const next: string[] = []
    for (const node of frontier) {
      for (const to of adj.get(node) ?? []) {
        if (parent.has(to)) continue
        parent.set(to, node)
        next.push(to)
      }
    }
    frontier = next
  }
  return parent
}

function chainTo(parent: Map<string, string | null>, target: string): string[] {
  const out: string[] = []
  let cur: string | null | undefined = target
  while (cur !== null && cur !== undefined && out.length <= MAX_HOPS + 1) {
    out.push(cur)
    cur = parent.get(cur)
  }
  return out.reverse()
}

export function computeAttackPaths(input: AttackInput): { paths: AttackPath[], coverage: AttackCoverage } {
  const entries = entryFiles(input.surface)
  const local = input.reach?.local
  const graph = Array.isArray(local)
  const adj = new Map<string, string[]>()
  for (const e of local ?? []) {
    const list = adj.get(e.from)
    if (list) list.push(e.to)
    else adj.set(e.from, [e.to])
  }
  for (const list of adj.values()) list.sort(byText)

  // Fichiers qui importent chaque module externe (index reach-index).
  const importers = new Map<string, Set<string>>()
  for (const e of input.reach?.entries ?? []) {
    if (e.kind !== 'import' || !safePath(e.path)) continue
    const set = importers.get(e.module) ?? new Set<string>()
    set.add(norm(e.path))
    importers.set(e.module, set)
  }
  const modules = [...importers.keys()]

  // Fichier visé → résultats qui le visent (index du résultat, cible affichée).
  const byFile = new Map<string, { idx: number, target: string }[]>()
  const findings = input.findings.slice(0, MAX_FINDINGS)
  const kinds: AttackPath['kind'][] = []
  findings.forEach((f, idx) => {
    let targets: { file: string, target: string }[]
    const pkgName = f.package?.name
    if (DEP_CATEGORIES.has(f.category) && f.package?.ecosystem && pkgName) {
      kinds[idx] = 'dependency'
      const files = new Set<string>()
      for (const mod of modules) if (moduleMatches(f.package.ecosystem, pkgName, mod)) for (const p of importers.get(mod)!) files.add(p)
      targets = [...files].sort(byText).slice(0, MAX_IMPORTERS).map(file => ({ file, target: pkgName }))
    }
    else if (SINK_CATEGORIES.has(f.category) && f.path && safePath(f.path)) {
      kinds[idx] = 'sink'
      targets = [{ file: norm(f.path), target: norm(f.path) }]
    }
    else return
    for (const t of targets) {
      const list = byFile.get(t.file)
      if (list) list.push({ idx, target: t.target })
      else byFile.set(t.file, [{ idx, target: t.target }])
    }
  })

  const starts = [...entries.keys()].sort(byText)
  let truncated = starts.length > MAX_ENTRY_FILES || input.findings.length > MAX_FINDINGS
    || !!input.reach?.truncated || !!input.surface?.truncated
  // Meilleur chemin de chaque (résultat, fichier d'entrée) ; un parcours par entrée, jeté aussitôt.
  const found = new Map<number, Omit<AttackPath, 'rank'>[]>()
  let budget = MAX_VISITS
  for (const file of starts.slice(0, MAX_ENTRY_FILES)) {
    if (budget <= 0) {
      truncated = true
      break
    }
    const entry = entries.get(file)!
    const parent = bfs(file, adj)
    budget -= parent.size
    const best = new Map<number, { chain: string[], target: string }>()
    for (const node of parent.keys()) {
      for (const hit of byFile.get(node) ?? []) {
        const cur = best.get(hit.idx)
        const chain = chainTo(parent, node)
        if (!cur || chain.length < cur.chain.length) best.set(hit.idx, { chain, target: hit.target })
      }
    }
    for (const [idx, b] of best) {
      const list = found.get(idx) ?? []
      list.push({ finding_id: findings[idx]!.id, kind: kinds[idx]!, entry, chain: b.chain, target: b.target })
      found.set(idx, list)
    }
  }

  const paths: AttackPath[] = []
  for (const idx of [...found.keys()].sort((a, b) => a - b)) {
    const list = found.get(idx)!
    list.sort((a, b) => authRank(a.entry.auth) - authRank(b.entry.auth) || a.chain.length - b.chain.length
      || byText(a.entry.file, b.entry.file))
    list.slice(0, MAX_PATHS_PER_FINDING).forEach((p, rank) => paths.push({ ...p, rank }))
  }
  return { paths, coverage: { graph, entries: input.surface?.routes.length ?? 0, truncated } }
}
