// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I22 (0.10, chantier E) : lecture de la sortie du module surface-index
// (SARIF 2.1.0 « informational »). Le contenu vient du dépôt analysé : il est
// traité comme donnée hostile, validé champ par champ, borné, dédupliqué et
// jamais interprété. Aucun extrait de code : seulement des métadonnées
// (méthode, chemin, port, nom de champ, fichier, ligne).

import { z } from 'zod'
import { artifactPath } from '../ai/reach'
import { maskSecrets } from '../findings/redact'
import { HTTP_METHODS } from './methods'

export const SURFACE_MODULE = 'surface-index'
export const SURFACE_PROPS = 'scanoria/surface'
export const SURFACE_DATA_VERSION = 1

export { HTTP_METHODS }
export const ENTRY_KINDS = ['expose', 'listen', 'config'] as const

/** Bornes de ce qui est gardé en base (attack_surfaces.data ≤ 256 Kio). */
export const LIMITS = { routes: 400, entrypoints: 60, forms: 80, openapi: 400, frameworks: 40, fields: 30 }
export const MAX_DATA_BYTES = 240 * 1024

// eslint-disable-next-line no-control-regex
const CTRL_RE = /[\u0000-\u001F\u007F\u2028\u2029]/g
const ROUTE_PATH_RE = /^\/[^\s]{0,299}$/
const NAME_RE = /^[a-z0-9][a-z0-9./@_-]{0,59}$/
const FIELD_RE = /^[A-Za-z0-9_.[\]-]{1,100}$/
const OPERATION_RE = /^[A-Za-z0-9_.-]{1,100}$/

const clean = (s: string, max: number) => s.replace(CTRL_RE, ' ').trim().slice(0, max)
/** Un secret littéral dans un chemin (jeton dans l'URL) n'est ni gardé ni renvoyé : seule sa forme reste. */
const maskPath = (s: string) => maskSecrets(s, { format: type => `{secret:${type.replace(/[^a-z0-9-]/gi, '')}}` }).text
const routePath = z.string().max(300).transform(s => clean(maskPath(clean(s, 300)), 300)).refine(s => ROUTE_PATH_RE.test(s))
const method = z.enum(HTTP_METHODS)
const smallName = z.string().max(60).refine(s => NAME_RE.test(s))
const language = z.enum(['python', 'javascript', 'typescript', 'go', 'java']).nullable().optional().transform(v => v ?? null)
const port = z.number().int().min(1).max(65535)

/** Garde d'authentification vue à côté de la route (surface-index 1.1.0) ; absente si inconnue. */
const auth = z.enum(['seen', 'not-seen']).optional().catch(undefined)
export const SurfaceRoute = z.object({ method, path: routePath, framework: smallName, language, auth, file: z.string(), line: z.number().int() })
export const SurfaceEntry = z.object({ kind: z.enum(ENTRY_KINDS), port: port.nullable(), framework: smallName.nullable(), language, file: z.string(), line: z.number().int() })
export const SurfaceForm = z.object({ method, action: routePath.nullable(), fields: z.array(z.string()), file: z.string(), line: z.number().int() })
export const SurfaceOperation = z.object({ method, path: routePath, operation_id: z.string().nullable(), file: z.string(), line: z.number().int() })

export type SurfaceRoute = z.infer<typeof SurfaceRoute>
export type SurfaceEntry = z.infer<typeof SurfaceEntry>
export type SurfaceForm = z.infer<typeof SurfaceForm>
export type SurfaceOperation = z.infer<typeof SurfaceOperation>

export interface SurfaceFramework { name: string, language: string | null, files: number }

/** Forme de attack_surfaces.data (version 1). */
export interface SurfaceData {
  version: number
  scan_id: string
  module_version: string | null
  languages: string[]
  frameworks: SurfaceFramework[]
  routes: SurfaceRoute[]
  entrypoints: SurfaceEntry[]
  forms: SurfaceForm[]
  openapi: SurfaceOperation[]
  /** Inventaire d'agents (K7) présent pour l'analyse : indice d'application LLM. */
  llm_hint: boolean
  totals: { routes: number, entrypoints: number, forms: number, openapi: number }
  truncated: boolean
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)

function location(res: Obj): { file: string, line: number } | null {
  const loc = Array.isArray(res.locations) && isObj(res.locations[0]) ? res.locations[0] : null
  const phys = loc && isObj(loc.physicalLocation) ? loc.physicalLocation : null
  const art = phys && isObj(phys.artifactLocation) ? phys.artifactLocation : null
  const file = artifactPath(art?.uri)
  const region = phys && isObj(phys.region) ? phys.region : null
  const line = typeof region?.startLine === 'number' && Number.isInteger(region.startLine) && region.startLine >= 1 && region.startLine <= 10_000_000
    ? region.startLine
    : 1
  return file ? { file, line } : null
}

/**
 * Sortie SARIF de surface-index → données bornées et dédupliquées, ou null si
 * le document n'est pas celui de l'outil.
 */
export function parseSurfaceSarif(doc: unknown, scanId: string): SurfaceData | null {
  if (!isObj(doc) || doc.version !== '2.1.0' || !Array.isArray(doc.runs) || !isObj(doc.runs[0])) return null
  const run = doc.runs[0]
  const driver = isObj(run.tool) && isObj(run.tool.driver) ? run.tool.driver : null
  if (driver?.name !== SURFACE_MODULE) return null
  const props = isObj(run.properties) && isObj(run.properties[SURFACE_PROPS]) ? run.properties[SURFACE_PROPS] : {}
  const out: SurfaceData = {
    version: SURFACE_DATA_VERSION,
    scan_id: scanId,
    module_version: typeof driver.version === 'string' && /^[0-9A-Za-z.+-]{1,40}$/.test(driver.version) ? driver.version : null,
    languages: Array.isArray(props.languages)
      ? [...new Set(props.languages.filter((l): l is string => typeof l === 'string' && language.safeParse(l).success))].sort((a, b) => a.localeCompare(b))
      : [],
    frameworks: [],
    routes: [],
    entrypoints: [],
    forms: [],
    openapi: [],
    llm_hint: false,
    totals: { routes: 0, entrypoints: 0, forms: 0, openapi: 0 },
    truncated: props.truncated === true,
  }
  if (Array.isArray(props.frameworks)) {
    for (const f of props.frameworks.slice(0, 200)) {
      if (!isObj(f) || !smallName.safeParse(f.name).success) continue
      const lang = language.safeParse(f.language)
      const files = typeof f.files === 'number' && Number.isInteger(f.files) && f.files >= 0 ? Math.min(f.files, 1_000_000) : 0
      if (out.frameworks.length < LIMITS.frameworks) out.frameworks.push({ name: f.name as string, language: lang.success ? lang.data : null, files })
    }
  }
  const seen = new Set<string>()
  const results = Array.isArray(run.results) ? run.results.slice(0, 20_000) : []
  for (const res of results) {
    if (!isObj(res) || typeof res.ruleId !== 'string' || !isObj(res.properties)) continue
    const where = location(res)
    if (!where) continue
    const p = res.properties
    const kind = res.ruleId.replace(/^surface-index\//, '')
    const key = `${kind}|${where.file}|${JSON.stringify(p)}`
    if (seen.has(key)) continue
    seen.add(key)
    if (kind === 'route') {
      const r = SurfaceRoute.safeParse({ ...p, ...where })
      if (!r.success) continue
      out.totals.routes++
      if (out.routes.length < LIMITS.routes) out.routes.push(r.data)
      else out.truncated = true
    }
    else if (kind === 'entrypoint') {
      const r = SurfaceEntry.safeParse({ ...p, framework: p.framework ?? null, ...where })
      if (!r.success) continue
      out.totals.entrypoints++
      if (out.entrypoints.length < LIMITS.entrypoints) out.entrypoints.push(r.data)
      else out.truncated = true
    }
    else if (kind === 'form') {
      const fields = Array.isArray(p.fields) ? [...new Set(p.fields.filter((f): f is string => typeof f === 'string' && FIELD_RE.test(f)))].slice(0, LIMITS.fields) : []
      const r = SurfaceForm.safeParse({ method: p.method, action: p.action ?? null, fields, ...where })
      if (!r.success) continue
      out.totals.forms++
      if (out.forms.length < LIMITS.forms) out.forms.push(r.data)
      else out.truncated = true
    }
    else if (kind === 'openapi') {
      const op = typeof p.operation_id === 'string' && OPERATION_RE.test(p.operation_id) ? p.operation_id : null
      const r = SurfaceOperation.safeParse({ method: p.method, path: p.path, operation_id: op, ...where })
      if (!r.success) continue
      out.totals.openapi++
      if (out.openapi.length < LIMITS.openapi) out.openapi.push(r.data)
      else out.truncated = true
    }
  }
  return shrink(out)
}

/** Taille JSON en octets UTF-8. */
export const dataBytes = (d: unknown) => Buffer.byteLength(JSON.stringify(d), 'utf8')

/** Réduit les listes de moitié jusqu'à tenir dans MAX_DATA_BYTES (attack_surfaces.data ≤ 256 Kio). */
export function shrink(d: SurfaceData): SurfaceData {
  let cur = d
  for (let i = 0; i < 12 && dataBytes(cur) > MAX_DATA_BYTES; i++) {
    const half = <T>(a: T[]) => a.slice(0, Math.floor(a.length / 2))
    cur = { ...cur, routes: half(cur.routes), openapi: half(cur.openapi), forms: half(cur.forms), entrypoints: half(cur.entrypoints), truncated: true }
  }
  return cur
}
