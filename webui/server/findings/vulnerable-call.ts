// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.8 (Q5) : fonctions vulnérables nommées par les avis (table
// advisory_functions, remplie par l'export d'osv-db) cherchées dans l'index
// des appels du dépôt (module reach-index, rien n'est exécuté). Aucun réseau :
// la comparaison reste dans l'appliance. Ne change ni gravité ni verdict.

import { isTestPath } from '#shared/test-paths'
import { CALL_STATES, type CallLocation, type CallNote, type CallSource, type CallState, type VulnerableCall } from '#shared/vulnerable-call'
import type { ReachEntry, ReachIndex } from '../ai/reach'
import { readScanIndex } from '../ai/reach'
import { ecosystemLanguages, moduleMatches } from '../ai/reach-context'
import { readResult } from '../scans/files'
import type { Queryable } from '../utils/db'

const MAX_LOCATIONS = 20
const MAX_FUNCTIONS = 20
const MAX_FINDINGS = 20_000

export interface AdvisoryFunctions {
  source: CallSource
  list: { package: string, path: string, names: string[] }[]
}

/** Écosystème sous un seul nom, qu'il vienne d'OSV (« crates.io ») ou d'un purl (« cargo »). */
export function canonicalEcosystem(e: string | null | undefined): string {
  const v = (e ?? '').toLowerCase()
  return ({ 'golang': 'go', 'crates.io': 'cargo', 'crates': 'cargo', 'rust-crate': 'cargo', 'python-pkg': 'pypi', 'python': 'pypi', 'node-pkg': 'npm', 'gomod': 'go', 'gobinary': 'go', 'jar': 'maven' } as Record<string, string>)[v] ?? v
}

function samePackage(eco: string, a: string, b: string): boolean {
  const norm = (s: string) => (eco === 'pypi' ? s.toLowerCase().replace(/[-_.]+/g, '-') : eco === 'maven' ? s.replace('/', ':') : s)
  return norm(a) === norm(b)
}

const isType = (seg: string | undefined) => !!seg && /^[A-Z]/.test(seg)
const segments = (s: string) => s.split(/::|[.#/]/).filter(Boolean)

/** Méthode d'un type (« Reader.Next ») : l'appel « r.Next() » ne se rattache pas à son type sans compiler. */
const isMethod = (eco: string, name: string) => (eco === 'go' ? name.includes('.') : eco === 'cargo' ? isType(name.split('::').at(-2)) : false)

type Hit = 'yes' | 'maybe' | 'no'

/** L'entrée vise-t-elle cette fonction ? Le composant et le module importé ont déjà été rapprochés. */
function hits(eco: string, name: string, path: string, e: ReachEntry): Hit {
  const yes = (b: boolean): Hit => (b ? 'yes' : 'no')
  // Go et Rust : une fonction importée ou passée en valeur compte aussi, son nom est complet.
  if (eco === 'go') return yes(e.symbol === `${path}.${name}`)
  if (eco === 'cargo') {
    const full = e.kind === 'call' ? e.symbol : e.module
    if (full === name) return 'yes'
    const want = segments(name)
    const got = segments(full)
    if (want.at(-1) !== got.at(-1)) return 'no'
    const [a, b] = [want.at(-2), got.at(-2)]
    if (isType(a) || isType(b)) return yes(a === b)
    // Fonction réexportée à la racine de la caisse ; ailleurs, une homonyme empêche de conclure.
    return a === b || got.length === 2 || want.length === 2 ? 'yes' : 'maybe'
  }
  if (e.kind !== 'call') return 'no'
  const want = segments(name)
  const got = segments(e.symbol)
  return yes(want.at(-1) === got.at(-1) && (!isType(want.at(-2)) || want.at(-2) === got.at(-2)))
}

const unknown = (note: CallNote, source: CallSource | null = null, functions: string[] = []): VulnerableCall =>
  ({ state: 'unknown', source, note, functions, locations: [], tests_only: false })

type Target = { path: string, name: string | null }

const label = (eco: string, t: Target) => (t.name === null ? `${t.path}.*` : eco === 'go' ? `${t.path}.${t.name}` : t.name).slice(0, 300)

/** Conclusion pour un composant, d'après un seul jeu d'avis de même origine. */
export function callOf(index: ReachIndex | null, pkg: { ecosystem?: string | null, name: string }, advisories: AdvisoryFunctions[]): VulnerableCall {
  const eco = canonicalEcosystem(pkg.ecosystem)
  const source: CallSource = advisories.some(a => a.source === 'advisory') ? 'advisory' : 'text'
  // Une liste tenue par la base prime sur des noms relevés dans un texte.
  const lists = advisories.filter(a => a.source === source).flatMap(a => a.list).filter(l => samePackage(eco, l.package, pkg.name))
  const targets = lists.flatMap((l): Target[] => (l.names.length ? l.names : [null]).map(name => ({ path: l.path, name })))
  if (!targets.length) return unknown('no-list')
  const names = (first: Target[]) => [...new Set([...first, ...targets].map(t => label(eco, t)))].slice(0, MAX_FUNCTIONS)
  if (!index) return unknown('no-index', source, names([]))
  const langs = ecosystemLanguages(eco)
  if (!langs.some(l => index.languages.includes(l))) return unknown('language', source, names([]))

  const paths = new Set(targets.map(t => t.path))
  const mine = index.entries.filter(e => (eco === 'go' ? paths.has(e.module) : moduleMatches(eco, pkg.name, e.module)))
  const found = new Map<string, CallLocation>()
  const called = new Set<Target>()
  let maybe = false
  for (const e of mine) {
    for (const t of targets) {
      // Paquet entier visé : l'importer suffit à l'utiliser (un import « _ » exécute son initialisation).
      const hit = t.name === null ? (e.module === t.path ? 'yes' : 'no') : hits(eco, t.name, t.path, e)
      if (hit === 'maybe') maybe = true
      if (hit !== 'yes') continue
      called.add(t)
      found.set(`${e.path}\n${e.line}`, { path: e.path.slice(0, 512), line: e.line, symbol: (e.symbol || e.module).slice(0, 200) })
    }
  }
  if (found.size) {
    const all = [...found.values()]
    // Le code livré d'abord : un appel dans un test ne dit rien de l'application.
    all.sort((a, b) => Number(isTestPath(a.path)) - Number(isTestPath(b.path)) || a.path.localeCompare(b.path, 'en') || a.line - b.line)
    const whole = [...called].every(t => t.name === null)
    return { state: 'called', source, note: whole ? 'package' : null, functions: names([...called]), locations: all.slice(0, MAX_LOCATIONS), tests_only: all.every(l => isTestPath(l.path)) }
  }
  // Des noms tirés d'un texte ne servent qu'à conclure « appelée ».
  if (source === 'text') return unknown('text', source, names([]))
  // Une conclusion négative demande une lecture complète et des noms sans équivoque.
  if (index.truncated) return unknown('incomplete', source, names([]))
  if (!mine.length) {
    if (eco !== 'go') return unknown('no-import', source, names([]))
    return { state: 'not-imported', source, note: null, functions: names([]), locations: [], tests_only: false }
  }
  if (maybe) return unknown('ambiguous', source, names([]))
  if (mine.some(e => e.kind === 'import' && (e.symbol === '.' || e.module.endsWith('*')))) return unknown('bulk', source, names([]))
  if (targets.some(t => t.name !== null && isMethod(eco, t.name))) return unknown('methods', source, names([]))
  return { state: 'imported', source, note: null, functions: names([]), locations: [], tests_only: false }
}

interface FindingRow { id: string, package: { ecosystem?: string | null, name?: string } | null, vuln_ids: string[] }
interface AdvisoryRow { ecosystem: string, advisory_id: string, aliases: string[], source: CallSource, functions: AdvisoryFunctions['list'] }

/**
 * Après l'ingestion : conclusions des vulnérabilités de dépendances vues dans
 * cette analyse. Un résultat est partagé par toutes les branches : une analyse
 * d'une autre branche ne peut que relever un appel, jamais l'effacer. Ne lève
 * jamais.
 */
export async function recordVulnerableCalls(db: Queryable, input: { scanId: string, projectId: string, scansDir: string }): Promise<number> {
  try {
    const scan = (await db.query<{ job_id: string | null, merged: boolean | null }>(
      `SELECT s.job_id, s.pull_request IS NULL AND (s.ref = 'archive' AND p.source_kind = 'archive' OR s.ref IN (p.default_branch, 'refs/heads/' || p.default_branch)) AS merged
         FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = $1 AND s.project_id = $2`, [input.scanId, input.projectId])).rows[0]
    if (!scan?.job_id) return 0
    // Re-corrélation, SBOM téléversé, image : pas de sources, la conclusion connue reste.
    const res = await readResult(input.scansDir, scan.job_id)
    if (res.kind !== 'ok' || res.result.source.kind === 'sbom' || res.result.source.kind === 'image') return 0
    const { rows } = await db.query<FindingRow>(
      `SELECT f.id, f.package, f.vuln_ids FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
        WHERE sf.scan_id = $1 AND f.project_id = $2 AND f.category IN ('sca', 'sbom') AND cardinality(f.vuln_ids) > 0
          AND f.package->>'name' IS NOT NULL AND NOT f.malicious
        ORDER BY f.id LIMIT $3`, [input.scanId, input.projectId, MAX_FINDINGS])
    if (!rows.length) return 0
    const byId = await advisoriesFor(db, [...new Set(rows.flatMap(r => r.vuln_ids))])
    const index = await readScanIndex(input.scansDir, scan.job_id)
    const cache = new Map<string, VulnerableCall>()
    const update = rows.map((r) => {
      const eco = canonicalEcosystem(r.package!.ecosystem)
      const key = JSON.stringify([eco, r.package!.name, [...r.vuln_ids].sort((a, b) => a.localeCompare(b, 'en'))])
      if (!cache.has(key)) {
        const lists = [...new Set(r.vuln_ids.flatMap(v => byId.get(v) ?? []))].filter(a => canonicalEcosystem(a.ecosystem) === eco)
        cache.set(key, callOf(index, { ecosystem: eco, name: r.package!.name! }, lists.map(a => ({ source: a.source, list: a.functions }))))
      }
      return { id: r.id, call: cache.get(key)! }
    })
    await db.query(
      `UPDATE findings f SET vulnerable_call = x.call
         FROM jsonb_to_recordset($1::jsonb) AS x(id uuid, call jsonb)
        WHERE f.id = x.id AND f.vulnerable_call IS DISTINCT FROM x.call
          AND ($2 OR x.call->>'state' = 'called' OR f.vulnerable_call IS NULL)`, [JSON.stringify(update), scan.merged === true])
    return update.filter(u => u.call.state === 'called').length
  }
  catch (err) {
    console.error('[findings] vulnerable calls not recorded:', (err as Error).message)
    return 0
  }
}

/** Avis connus par leur identifiant ou un alias (la même CVE a souvent un avis GHSA et un avis GO ou RUSTSEC). */
async function advisoriesFor(db: Queryable, ids: string[]): Promise<Map<string, AdvisoryRow[]>> {
  const { rows } = await db.query<AdvisoryRow>(
    'SELECT ecosystem, advisory_id, aliases, source, functions FROM advisory_functions WHERE advisory_id = ANY($1::text[]) OR aliases && $1::text[]', [ids])
  const out = new Map<string, AdvisoryRow[]>()
  for (const r of rows) {
    for (const id of [r.advisory_id, ...r.aliases]) {
      const at = out.get(id)
      if (at) at.push(r)
      else out.set(id, [r])
    }
  }
  return out
}

/** Filtre de la liste ; « unknown » réunit les vulnérabilités de dépendances sans conclusion. */
export function callClause(state: CallState): string {
  if (!CALL_STATES.includes(state)) throw new Error('unknown call state')
  if (state === 'unknown') return `(f.category IN ('sca', 'sbom') AND cardinality(f.vuln_ids) > 0 AND COALESCE(f.vulnerable_call->>'state', 'unknown') = 'unknown')`
  return `COALESCE(f.vulnerable_call->>'state' = '${state}', false)`
}
