// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.4 (Q4) : production ou développement. Le runner relève les faits dans
// scopes.json (scanoria.depscope : verrous, Dockerfile, .dockerignore) ; ce
// fichier tranche, pour les dépendances et les fichiers de code. La portée joue
// sur la priorité et la vue « À corriger » ; ni la gravité ni le verdict ne la
// lisent. Dans le doute, aucune conclusion : le résultat est traité comme livré.

import { join } from 'node:path'
import { z } from 'zod'
import { SCOPE_FILTERS, type ScopeFilter, type ScopeInfo } from '#shared/scope'
import { isTestPath } from '#shared/test-paths'
import type { Queryable } from '../utils/db'
import { readContainedFile, readResult, resultDir, resultsRoot } from '../scans/files'

export const SCOPES_FILE = 'scopes.json'
const MAX_BYTES = 8 * 1024 * 1024
const ECOSYSTEMS = ['npm', 'pypi', 'composer'] as const
type Ecosystem = (typeof ECOSYSTEMS)[number]

const path = z.string().min(1).max(1024)
const ScopesDoc = z.object({
  schema: z.literal(1),
  locks: z.array(z.object({ path, ecosystem: z.enum(ECOSYSTEMS), opaque: z.boolean(), dev: z.array(z.string().max(400)), prod: z.array(z.string().max(400)) })),
  images: z.array(z.object({ path, dev: z.boolean(), opaque: z.boolean(), copies: z.array(z.string().max(4096)), dev_installs: z.array(z.enum(ECOSYSTEMS)), dev_unknown: z.boolean(), ignore: z.record(z.string(), z.array(z.string().max(500))) })),
})
type Doc = z.infer<typeof ScopesDoc>
interface Lock { path: string, ecosystem: Ecosystem, opaque: boolean, dev: Set<string>, prod: Set<string> }
export interface Scopes { locks: Lock[], images: Doc['images'] }

export function parseScopes(raw: string): Scopes | null {
  try {
    const r = ScopesDoc.safeParse(JSON.parse(raw))
    if (!r.success) return null
    const names = (l: Doc['locks'][number], v: string[]) => new Set(v.map(x => canonical(l.ecosystem, x)))
    return { images: r.data.images, locks: r.data.locks.map(l => ({ ...l, dev: names(l, l.dev), prod: names(l, l.prod) })) }
  }
  catch {
    return null
  }
}

/** Noms comparés comme le registre les compare (PEP 503 pour PyPI, sans casse pour Composer). */
function canonical(eco: Ecosystem, spec: string): string {
  if (eco === 'npm') return spec
  const at = spec.lastIndexOf('@')
  const name = spec.slice(0, at).toLowerCase()
  return `${eco === 'pypi' ? name.replace(/[-_.]+/g, '-') : name}${spec.slice(at)}`
}

const dirname = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '')

// ---------------------------------------------------------------------------
// Motifs de COPY et de .dockerignore : appariement sans expression régulière,
// les motifs viennent du dépôt analysé (coût borné).
// ---------------------------------------------------------------------------

/** « * » et « ? » dans un segment, à la manière de filepath.Match (classes [...] : l'image est rendue illisible par le runner). */
function segmentMatches(pattern: string, text: string): boolean {
  let p = 0
  let t = 0
  let star = -1
  let mark = 0
  while (t < text.length) {
    if (pattern[p] === '*') {
      star = p++
      mark = t
    }
    else if (p < pattern.length && (pattern[p] === '?' || pattern[p] === text[t])) {
      p++
      t++
    }
    else if (star >= 0) {
      p = star + 1
      t = ++mark
    }
    else return false
  }
  while (pattern[p] === '*') p++
  return p === pattern.length
}

/** Le motif désigne-t-il ce chemin ou l'un de ses dossiers parents ? */
export function coversPath(pattern: string, file: string): boolean {
  const pat = pattern.split('/').filter(s => s && s !== '.')
  const segs = file.split('/')
  if (!pat.length) return true
  // Positions du motif atteintes après chaque segment du chemin ; « ** » avale zéro segment ou plus.
  const close = (s: Set<number>) => {
    for (const i of s) if (pat[i] === '**') s.add(i + 1)
    return s
  }
  let at = close(new Set([0]))
  for (const seg of segs) {
    const next = new Set<number>()
    for (const i of at) {
      if (pat[i] === '**') next.add(i)
      else if (i < pat.length && segmentMatches(pat[i]!, seg)) next.add(i + 1)
    }
    at = close(next)
    if (at.has(pat.length)) return true
  }
  return false
}

/** Dernière ligne de .dockerignore qui désigne le chemin : « ! » le garde. */
export function dockerIgnored(lines: string[], file: string): boolean {
  let ignored = false
  for (const line of lines) {
    const keep = line.startsWith('!')
    const pattern = (keep ? line.slice(1) : line).trim().replace(/^\/+/, '')
    if (pattern && ignored === keep && coversPath(pattern, file)) ignored = !keep
  }
  return ignored
}

/** Portée d'une dépendance installée, toutes origines du dépôt confondues ; null dans le doute. */
export function packageScope(s: Scopes, ecosystem: string | null, name: string, version: string | null): ScopeInfo | null {
  if (!version) return null
  const named = ecosystem?.toLowerCase().replace('packagist', 'composer')
  const ecos = ECOSYSTEMS.filter(e => named === undefined || named === e)
  let dev: { eco: Ecosystem, info: ScopeInfo } | null = null
  for (const eco of ecos) {
    const spec = canonical(eco, `${name}@${version}`)
    for (const l of s.locks) {
      if (l.ecosystem !== eco) continue
      const test = isTestPath(l.path)
      // Un verrou illisible hors des tests peut contenir ce paquet en production.
      if (l.opaque) {
        if (test) continue
        return null
      }
      const inProd = l.prod.has(spec)
      const inDev = l.dev.has(spec)
      if (inProd && !test) return { scope: 'production', reason: 'lock', file: l.path }
      if (!inProd && !inDev) continue
      if (dev && dev.eco !== eco) return null
      dev ??= { eco, info: { scope: 'development', reason: test ? 'test-file' : /\.txt$/.test(l.path) ? 'dev-file' : 'lock', file: l.path } }
    }
  }
  if (!dev) return null
  if (dev.info.reason === 'test-file') return dev.info
  const images = s.images.filter(i => !i.dev && !isTestPath(i.path))
  const image = images.find(i => i.dev_installs.includes(dev!.eco))
  if (image) return { scope: 'production', reason: 'image-dev', file: image.path }
  // Une image lance un script ou une variable : ce qu'elle installe n'est pas connu.
  return images.some(i => i.dev_unknown) ? null : dev.info
}

/** Portée d'un fichier de code d'après les images du dépôt ; null si aucune ne permet d'en juger. */
export function fileScope(s: Scopes, file: string): ScopeInfo | null {
  let near: string | null = null
  for (const i of s.images) {
    if (i.dev || isTestPath(i.path)) continue
    for (const [ctx, ignore] of Object.entries(i.ignore)) {
      if (ctx && !file.startsWith(`${ctx}/`)) continue
      const rel = ctx ? file.slice(ctx.length + 1) : file
      if (i.copies.some(c => coversPath(c, rel)) && !dockerIgnored(ignore, rel)) return { scope: 'production', reason: 'image-copy', file: i.path }
    }
    const dir = dirname(i.path)
    if (dir && !file.startsWith(`${dir}/`)) continue
    // Copie illisible (variable, montage) : le fichier peut y être.
    if (i.opaque || !i.copies.length) return null
    near ??= i.path
  }
  return near ? { scope: 'not-shipped', reason: 'image-none', file: near } : null
}

export const PACKAGE_CATEGORIES = ['sca', 'sbom'] as const
export const FILE_CATEGORIES = ['sast', 'quality', 'lint'] as const

interface Row { id: string, category: string, path: string | null, package: { ecosystem?: string | null, name?: string, version?: string | null } | null }

/** Portée des résultats d'une analyse, calculée une fois par paquet ou fichier. */
export function scopeOf(s: Scopes): (r: Row) => ScopeInfo | null {
  const cache = new Map<string, ScopeInfo | null>()
  return (r) => {
    const pkg = r.package?.name ? r.package : null
    const byPackage = pkg && (PACKAGE_CATEGORIES as readonly string[]).includes(r.category)
    const byFile = !pkg && r.path && (FILE_CATEGORIES as readonly string[]).includes(r.category)
    if (!byPackage && !byFile) return null
    const key = byPackage ? `p\n${pkg.ecosystem ?? ''}\n${pkg.name}\n${pkg.version ?? ''}` : `f\n${r.path}`
    if (!cache.has(key)) cache.set(key, byPackage ? packageScope(s, pkg.ecosystem ?? null, pkg.name!, pkg.version ?? null) : fileScope(s, r.path!))
    return cache.get(key) ?? null
  }
}

interface ScanRow { job_id: string | null, merged: boolean }

/**
 * Après l'ingestion : portée des résultats et des composants vus dans cette
 * analyse. Une analyse d'une autre branche ne fait jamais passer un résultat en
 * « développement » : un seul résultat est partagé par toutes les branches.
 * Ne lève jamais.
 */
export async function recordFindingScopes(db: Queryable, input: { scanId: string, projectId: string, scansDir: string }): Promise<number> {
  try {
    const scan = (await db.query<ScanRow>(
      `SELECT s.job_id, s.pull_request IS NULL AND (s.ref = 'archive' AND p.source_kind = 'archive' OR s.ref IN (p.default_branch, 'refs/heads/' || p.default_branch)) AS merged
         FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = $1 AND s.project_id = $2`, [input.scanId, input.projectId])).rows[0]
    if (!scan?.job_id) return 0
    const res = await readResult(input.scansDir, scan.job_id)
    // Re-corrélation, SBOM téléversé, image : pas de sources, la portée connue reste.
    if (res.kind !== 'ok' || res.result.source.kind === 'sbom' || res.result.source.kind === 'image') return 0
    const raw = await readContainedFile(resultsRoot(input.scansDir), join(resultDir(input.scansDir, scan.job_id), SCOPES_FILE), MAX_BYTES)
    const scopes = Buffer.isBuffer(raw) ? parseScopes(raw.toString('utf8')) : null
    const of = scopeOf(scopes ?? { locks: [], images: [] })
    const { rows } = await db.query<Row>(
      `SELECT f.id, f.category, f.path, f.package FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
        WHERE sf.scan_id = $1 AND f.project_id = $2 AND f.category = ANY($3::text[])`,
      [input.scanId, input.projectId, [...PACKAGE_CATEGORIES, ...FILE_CATEGORIES]])
    const update = rows.map(r => ({ id: r.id, scope: of(r) }))
    await db.query(
      `UPDATE findings f SET scope = NULLIF(x.scope, 'null'::jsonb)
         FROM jsonb_to_recordset($1::jsonb) AS x(id uuid, scope jsonb)
        WHERE f.id = x.id AND f.scope IS DISTINCT FROM NULLIF(x.scope, 'null'::jsonb)
          AND ($2 OR COALESCE(x.scope->>'scope', 'production') = 'production')`, [JSON.stringify(update), scan.merged === true])
    if (scopes) await recordComponents(db, input.scanId, scopes)
    return update.filter(u => u.scope).length
  }
  catch (err) {
    console.error('[findings] scopes not recorded:', (err as Error).message)
    return 0
  }
}

async function recordComponents(db: Queryable, scanId: string, scopes: Scopes): Promise<void> {
  const { rows } = await db.query<{ purl: string, ecosystem: string, name: string, version: string | null }>(
    'SELECT purl, ecosystem, name, version FROM sbom_components WHERE scan_id = $1 AND ecosystem = ANY($2::text[])', [scanId, [...ECOSYSTEMS]])
  const known = rows.map(r => ({ purl: r.purl, scope: packageScope(scopes, r.ecosystem, r.name, r.version)?.scope })).filter(r => r.scope)
  if (known.length) {
    await db.query(
      `UPDATE sbom_components c SET scope = x.scope FROM jsonb_to_recordset($2::jsonb) AS x(purl text, scope text)
        WHERE c.scan_id = $1 AND c.purl = x.purl`, [scanId, JSON.stringify(known)])
  }
}

/** Filtre de la liste. */
export function scopeClause(scope: ScopeFilter): string {
  if (!SCOPE_FILTERS.includes(scope)) throw new Error('unknown scope')
  return scope === 'unknown' ? 'f.scope IS NULL' : `COALESCE(f.scope->>'scope' = '${scope}', false)`
}
