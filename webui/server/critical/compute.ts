// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) : calcul des zones critiques d'une analyse et du score de
// criticité de ses résultats (docs/CHEMIN-CRITIQUE.md, section 3). Fonction
// pure, déterministe, SANS IA : le même arbre, les mêmes index et la même
// configuration donnent toujours le même résultat (G11). Le score relève la
// priorité d'un résultat, il ne baisse jamais une gravité.
//
// Score : 3 secret trouvé dans la construction ou la livraison (Z6, Z7) ;
// 2 fichier en zone, ou dépendance importée depuis un fichier en zone Z1–Z4 ;
// 1 dépendance importée ailleurs ; 0 hors zone ; null indéterminé (dépendance
// dont l'import ne peut pas être établi : langage non couvert, index absent ou
// tronqué, correspondance de noms heuristique).

import type { CriticalScore, CriticalZone } from '#shared/critical'
import { isTestPath } from '#shared/test-paths'
import type { ReachIndex } from '../ai/reach'
import { ecosystemLanguages, exactImportNames, moduleMatches } from '../ai/reach-context'
import { compilePattern } from '../findings/codeowners'
import type { SurfaceData } from '../surface/parse'
import { callSignal, importSignal, pathSignals } from './signals'

/** Au plus autant de lignes de zones enregistrées par analyse (le décompte, lui, est complet). */
export const MAX_ZONE_ROWS = 5000
export const MAX_CONFIG_ENTRIES = 100

export type ZoneSource = 'auto' | 'config'

/**
 * add : .scanoria.yml (repo-config.ts), qui ne peut que relever la criticité.
 * exclude : réservé à une décision prise dans la console (P3 et suivantes),
 * jamais lu depuis le dépôt.
 */
export interface CriticalConfig {
  add?: { path: string, zone: CriticalZone, reason: string }[]
  exclude?: { path: string, reason: string }[]
}

export interface FindingInput {
  id: string
  path: string | null
  category: string
  package: { ecosystem?: string | null, name?: string | null } | null
}

export interface ZoneRow {
  zone: CriticalZone
  path: string | null
  purl: string | null
  signal: string
  source: ZoneSource
}

export interface FindingScore {
  finding_id: string
  score: CriticalScore
  zones: CriticalZone[]
}

export interface CriticalCoverage {
  /** Liste des fichiers de l'arbre fournie par le runner (paths.txt). */
  tree_listed: boolean
  surface: boolean
  reach: boolean
  reach_truncated: boolean
  reach_languages: string[]
  /** Liste des fichiers tronquée à la borne du runner (renseigné par record.ts). */
  tree_truncated?: boolean
  /** Motifs de .scanoria.yml refusés (trop riches, « .. »…). */
  config_rejected: number
  /** P2 : chemins d'attaque (renseigné par record.ts). */
  paths?: { graph: boolean, entries: number, truncated: boolean }
  /** P3 : chaînes toxiques (renseigné par record.ts). */
  chains?: { codeowners: boolean, truncated: boolean }
}

export interface CriticalResult {
  zones: ZoneRow[]
  /** Fichiers (et dépendances) par zone, avant plafonnement des lignes. */
  counts: Record<CriticalZone, number>
  truncated: boolean
  findings: FindingScore[]
  coverage: CriticalCoverage
}

export interface CriticalInput {
  paths: string[] | null
  surface: SurfaceData | null
  reach: ReachIndex | null
  config: CriticalConfig | null
  findings: FindingInput[]
}

const FILE_ZONES_FOR_DEPS: readonly CriticalZone[] = ['Z1', 'Z2', 'Z3', 'Z4']
const ORDER: readonly CriticalZone[] = ['Z1', 'Z2', 'Z3', 'Z4', 'Z5', 'Z6', 'Z7', 'Z8']
const DEP_CATEGORIES = new Set(['sca', 'sbom'])
// Ordre stable et indépendant de la locale du serveur (Sonar S2871).
const byText = (a: string, b: string): number => a.localeCompare(b, 'en')

function norm(path: string): string {
  return path.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
}

export function computeCritical(input: CriticalInput): CriticalResult {
  // fichier → zone → (signal, source) ; Map ordonnée par insertion, triée à la fin.
  const files = new Map<string, Map<CriticalZone, { signal: string, source: ZoneSource }>>()
  const zoneOf = (path: string) => {
    let m = files.get(path)
    if (!m) files.set(path, m = new Map())
    return m
  }
  const add = (path: string, zone: CriticalZone, signal: string, source: ZoneSource = 'auto') => {
    const m = zoneOf(path)
    if (!m.has(zone)) m.set(zone, { signal, source })
  }

  const all = new Set<string>()
  for (const p of input.paths ?? []) if (p) all.add(norm(p))
  for (const f of input.findings) if (f.path) all.add(norm(f.path))
  const surface = input.surface
  const reach = input.reach

  for (const p of all) for (const s of pathSignals(p)) add(p, s.zone, s.signal)

  if (surface) {
    const mark = (file: string | null | undefined, signal: string) => {
      if (!file) return
      const p = norm(file)
      if (isTestPath(p)) return
      all.add(p)
      add(p, 'Z1', signal)
    }
    for (const r of surface.routes) mark(r.file, 'surface:route')
    for (const e of surface.entrypoints) mark(e.file, `surface:${e.kind}`)
    for (const f of surface.forms) mark(f.file, 'surface:form')
    for (const o of surface.openapi) mark(o.file, 'surface:openapi')
  }

  // Modules importés, regroupés pour la correspondance des dépendances.
  const byModule = new Map<string, Set<string>>()
  if (reach) {
    for (const e of reach.entries) {
      const p = norm(e.path)
      if (!p || isTestPath(p)) continue
      let set = byModule.get(e.module)
      if (!set) byModule.set(e.module, set = new Set())
      set.add(p)
      const sig = e.kind === 'call' ? callSignal(e.module, e.symbol) : importSignal(e.module)
      if (sig) {
        all.add(p)
        add(p, sig.zone, sig.signal)
      }
    }
  }

  // .scanoria.yml : exclusions (signaux automatiques seulement), puis ajouts.
  let rejected = 0
  const cfg = input.config
  for (const ex of (cfg?.exclude ?? []).slice(0, MAX_CONFIG_ENTRIES)) {
    const match = compilePattern(ex.path)
    if (!match) {
      rejected++
      continue
    }
    for (const [p, m] of files) {
      if (!match(p)) continue
      for (const [z, v] of [...m]) if (v.source === 'auto') m.delete(z)
    }
  }
  for (const ad of (cfg?.add ?? []).slice(0, MAX_CONFIG_ENTRIES)) {
    const match = compilePattern(ad.path)
    if (!match) {
      rejected++
      continue
    }
    for (const p of all) if (match(p)) zoneOf(p).set(ad.zone, { signal: 'config', source: 'config' })
  }

  const fileZones = (path: string | null): CriticalZone[] => {
    if (!path) return []
    const m = files.get(norm(path))
    return m ? ORDER.filter(z => m.has(z)) : []
  }

  // Dépendances : où le composant est-il importé ?
  const modules = [...byModule.keys()]
  const depCache = new Map<string, { score: CriticalScore, files: string[] }>()
  const depScore = (eco: string, name: string): { score: CriticalScore, files: string[] } => {
    const key = `${eco}\0${name}`
    const hit = depCache.get(key)
    if (hit) return hit
    const where = new Set<string>()
    for (const mod of modules) if (moduleMatches(eco, name, mod)) for (const p of byModule.get(mod)!) where.add(p)
    let res: { score: CriticalScore, files: string[] }
    if (where.size) {
      const inZone = [...where].filter(p => fileZones(p).some(z => FILE_ZONES_FOR_DEPS.includes(z))).sort(byText)
      res = inZone.length ? { score: 2, files: inZone } : { score: 1, files: [] }
    }
    else {
      const langs = ecosystemLanguages(eco)
      const covered = !!reach && !reach.truncated && langs.length > 0 && langs.some(l => reach.languages.includes(l))
      res = { score: covered && exactImportNames(eco) ? 0 : null, files: [] }
    }
    depCache.set(key, res)
    return res
  }

  const deps = new Map<string, string>() // purl simplifié → signal
  const scores: FindingScore[] = []
  for (const f of input.findings) {
    const eco = f.package?.ecosystem ?? ''
    const name = f.package?.name ?? ''
    if (DEP_CATEGORIES.has(f.category) && eco && name) {
      const d = depScore(eco, name)
      const purl = `${eco.toLowerCase()}/${name}`
      if (d.score !== null && d.score >= 1 && purl.length <= 1024) deps.set(purl, d.score === 2 ? 'reach:import-from-zone' : 'reach:import')
      scores.push({ finding_id: f.id, score: d.score, zones: d.score !== null && d.score >= 1 ? ['Z5'] : [] })
      continue
    }
    if (!f.path) {
      scores.push({ finding_id: f.id, score: null, zones: [] })
      continue
    }
    const zones = fileZones(f.path).filter(z => z !== 'Z5')
    let score: CriticalScore = zones.length ? 2 : 0
    if (f.category === 'secrets' && zones.some(z => z === 'Z6' || z === 'Z7')) score = 3
    scores.push({ finding_id: f.id, score, zones })
  }

  const counts = Object.fromEntries(ORDER.map(z => [z, 0])) as Record<CriticalZone, number>
  const rows: ZoneRow[] = []
  for (const p of [...files.keys()].sort(byText)) {
    const m = files.get(p)!
    for (const z of ORDER) {
      const v = m.get(z)
      if (!v) continue
      counts[z]++
      rows.push({ zone: z, path: p, purl: null, signal: v.signal, source: v.source })
    }
  }
  for (const [purl, signal] of [...deps].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    counts.Z5++
    rows.push({ zone: 'Z5', path: null, purl, signal, source: 'auto' })
  }
  // Plafond : la zone Z5 et les zones rares d'abord ne doivent pas être évincées par Z1 sur un gros dépôt.
  rows.sort((a, b) => counts[a.zone] - counts[b.zone] || ORDER.indexOf(a.zone) - ORDER.indexOf(b.zone))
  const truncated = rows.length > MAX_ZONE_ROWS

  return {
    zones: rows.slice(0, MAX_ZONE_ROWS),
    counts,
    truncated,
    findings: scores,
    coverage: {
      tree_listed: input.paths !== null,
      surface: !!surface,
      reach: !!reach,
      reach_truncated: !!reach?.truncated,
      reach_languages: reach ? [...reach.languages].sort(byText) : [],
      config_rejected: rejected,
    },
  }
}
