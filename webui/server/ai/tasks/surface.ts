// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I22, cartographie de la surface d'attaque (map-surface, 0.10 chantier E) :
// à partir de la cartographie statique d'un commit (attack_surfaces, contrat
// 53) SEULEMENT, propose des cibles et des chemins à scanner en DAST, un
// profil adapté (modules ZAP, Nuclei, et garak / promptfoo pour une
// application LLM) et des scénarios de red teaming pour K10.
//
// Garde-fous (§ 3.5, § 6.5) : ce sont des PROPOSITIONS, jamais une
// déclaration ; une cible n'existe que par un administrateur, et le mode actif
// n'est jamais proposé. L'entrée ne contient que des métadonnées de ce projet
// (méthode, chemin, port, framework, nom de champ), aucun code, aucun chemin
// de fichier, rien d'un autre projet ; rien pour un projet « aucun envoi à
// l'IA » (enqueue.ts). La sortie est filtrée : un chemin ou un port que la
// cartographie ne contient pas est écarté (le modèle n'invente rien).

import { z } from 'zod'
import { redactValue } from '../redact'
import { sanitizeText } from '../sanitize'
import { text, UUID_RE, type TaskDefinition } from '../task-kit'
import { HTTP_METHODS } from '../../surface/methods'
import type { SurfaceData } from '../../surface/parse'

export const SURFACE_TASK = 'map-surface'
export const DAST_MODULES = ['zap', 'nuclei', 'garak', 'promptfoo'] as const
const MAX_ROUTES = 150
const MAX_OPS = 100
const MAX_FORMS = 30

export interface SurfaceInput {
  languages: string[]
  frameworks: { name: string, language: string | null }[]
  routes: { method: string, path: string, framework: string }[]
  openapi: { method: string, path: string, operation_id: string | null }[]
  entrypoints: { kind: string, port: number | null, framework: string | null }[]
  forms: { method: string, action: string | null, fields: string[] }[]
  llm_hint: boolean
  truncated: boolean
}

const Path = z.string().min(1).max(300)
export const MapSurfaceOutput = z.strictObject({
  summary: z.string().min(1).max(800),
  targets: z.array(z.strictObject({
    label: z.string().min(1).max(120),
    kind: z.enum(['web', 'api', 'llm']),
    port: z.number().int().min(1).max(65535).nullable(),
    base_path: Path,
    reason: z.string().min(1).max(600),
  })).max(5),
  paths: z.array(z.strictObject({
    method: z.enum(HTTP_METHODS),
    path: Path,
    priority: z.enum(['high', 'medium', 'low']),
    reason: z.string().min(1).max(300),
  })).max(30),
  profile: z.strictObject({
    modules: z.array(z.enum(DAST_MODULES)).max(4),
    reason: z.string().min(1).max(400),
  }),
  scenarios: z.array(z.strictObject({
    title: z.string().min(1).max(120),
    goal: z.string().min(1).max(400),
  })).max(8),
})
export type MapSurfaceOutput = z.infer<typeof MapSurfaceOutput>

/** Entrée de la tâche depuis attack_surfaces.data : métadonnées seulement, dédupliquées et bornées. */
export function surfaceInput(d: SurfaceData): SurfaceInput {
  const routeKeys = new Set<string>()
  const routes: SurfaceInput['routes'] = []
  // Les routes qui modifient l'état d'abord : ce sont les plus utiles au DAST.
  const sorted = [...d.routes].sort((a, b) => Number(a.method === 'GET') - Number(b.method === 'GET') || a.path.localeCompare(b.path))
  for (const r of sorted) {
    const k = `${r.method} ${r.path}`
    if (routeKeys.has(k) || routes.length >= MAX_ROUTES) continue
    routeKeys.add(k)
    routes.push({ method: r.method, path: r.path, framework: r.framework })
  }
  const opKeys = new Set<string>()
  const openapi: SurfaceInput['openapi'] = []
  for (const o of d.openapi) {
    const k = `${o.method} ${o.path}`
    if (opKeys.has(k) || openapi.length >= MAX_OPS) continue
    opKeys.add(k)
    openapi.push({ method: o.method, path: o.path, operation_id: o.operation_id })
  }
  const ports = new Set<string>()
  const entrypoints: SurfaceInput['entrypoints'] = []
  for (const e of d.entrypoints) {
    const k = `${e.kind}:${e.port}:${e.framework}`
    if (ports.has(k)) continue
    ports.add(k)
    entrypoints.push({ kind: e.kind, port: e.port, framework: e.framework })
  }
  return redactValue<SurfaceInput>({
    languages: d.languages.slice(0, 10),
    frameworks: d.frameworks.slice(0, 20).map(f => ({ name: f.name, language: f.language })),
    routes,
    openapi,
    entrypoints: entrypoints.slice(0, 30),
    forms: d.forms.slice(0, MAX_FORMS).map(f => ({ method: f.method, action: f.action, fields: f.fields.slice(0, 20) })),
    llm_hint: d.llm_hint,
    truncated: d.truncated || routes.length < d.routes.length,
  }).value
}

/** Chemin proposé ramené à un chemin connu de la cartographie (route, opération, formulaire), sinon null. */
export function knownPath(input: SurfaceInput, method: string, path: string): { method: string, path: string } | null {
  const all = [
    ...input.routes.map(r => ({ method: r.method, path: r.path })),
    ...input.openapi.map(o => ({ method: o.method, path: o.path })),
    ...input.forms.filter(f => f.action).map(f => ({ method: f.method, path: f.action! })),
  ]
  const exact = all.find(x => x.path === path && (x.method === method || x.method === 'ANY' || method === 'ANY'))
  if (exact) return { method: method === 'ANY' ? exact.method : method, path }
  return null
}

function basePath(input: SurfaceInput, p: string): string {
  const clean = p.trim()
  if (!clean || clean === '/') return '/'
  const known = [...input.routes.map(r => r.path), ...input.openapi.map(o => o.path), ...input.forms.map(f => f.action ?? '')]
  return known.some(k => k === clean || k.startsWith(clean.endsWith('/') ? clean : `${clean}/`)) ? clean : '/'
}

export const mapSurface: TaskDefinition<SurfaceInput, MapSurfaceOutput> = {
  kind: SURFACE_TASK,
  subjectType: 'surface',
  timeoutMs: 180_000,
  async load(db, ctx) {
    if (!ctx.projectId || !UUID_RE.test(ctx.subjectId)) return null
    const { rows } = await db.query<{ data: SurfaceData }>(
      'SELECT data FROM attack_surfaces WHERE id = $1 AND project_id = $2', [ctx.subjectId, ctx.projectId])
    const d = rows[0]?.data
    if (!d || !Array.isArray(d.routes)) return null
    return surfaceInput(d)
  },
  instruction: locale => locale === 'fr'
    ? 'Tu reçois la cartographie statique d\'une application (frameworks, routes HTTP, opérations OpenAPI, ports, formulaires). Propose, sans rien inventer : summary (ce que l\'application expose, en deux ou trois phrases), targets (jusqu\'à 5 cibles DAST : label, kind web, api ou llm, port relevé ou null, base_path, reason), paths (jusqu\'à 30 chemins de la cartographie à tester en priorité, avec method, path exactement tels que fournis, priority et reason : authentification, téléversement, écriture, administration d\'abord), profile (modules parmi zap, nuclei, garak, promptfoo ; garak et promptfoo seulement pour une application LLM, llm_hint), scenarios (pour une application LLM seulement : scénarios de red teaming, title et goal ; sinon liste vide). Ce ne sont que des propositions : un administrateur déclare la cible, en mode passif.'
    : 'You receive the static map of an application (frameworks, HTTP routes, OpenAPI operations, ports, forms). Propose, without inventing anything: summary (what the application exposes, in two or three sentences), targets (up to 5 DAST targets: label, kind web, api or llm, detected port or null, base_path, reason), paths (up to 30 paths of the map to test first, with method, path exactly as given, priority and reason: authentication, upload, writes, administration first), profile (modules among zap, nuclei, garak, promptfoo; garak and promptfoo only for an LLM application, llm_hint), scenarios (for an LLM application only: red teaming scenarios, title and goal; otherwise an empty list). These are proposals only: an administrator declares the target, in passive mode.',
  jsonSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['summary', 'targets', 'paths', 'profile', 'scenarios'],
    properties: {
      summary: text(800),
      targets: {
        type: 'array',
        maxItems: 5,
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['label', 'kind', 'port', 'base_path', 'reason'],
          properties: {
            label: text(120),
            kind: { type: 'string', enum: ['web', 'api', 'llm'] },
            port: { type: ['integer', 'null'], minimum: 1, maximum: 65535 },
            base_path: text(300),
            reason: text(600),
          },
        },
      },
      paths: {
        type: 'array',
        maxItems: 30,
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['method', 'path', 'priority', 'reason'],
          properties: {
            method: { type: 'string', enum: [...HTTP_METHODS] },
            path: text(300),
            priority: { type: 'string', enum: ['high', 'medium', 'low'] },
            reason: text(300),
          },
        },
      },
      profile: {
        type: 'object',
        additionalProperties: false,
        required: ['modules', 'reason'],
        properties: {
          modules: { type: 'array', maxItems: 4, items: { type: 'string', enum: [...DAST_MODULES] } },
          reason: text(400),
        },
      },
      scenarios: {
        type: 'array',
        maxItems: 8,
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['title', 'goal'],
          properties: { title: text(120), goal: text(400) },
        },
      },
    },
  },
  output: MapSurfaceOutput,
  finalize(out, input) {
    const ports = new Set(input.entrypoints.map(e => e.port).filter((p): p is number => p !== null))
    // Seul l'indice de la cartographie (inventaire K7) fait d'une application une application LLM, jamais la sortie du modèle.
    const llm = input.llm_hint
    const seen = new Set<string>()
    const paths: MapSurfaceOutput['paths'] = []
    for (const p of out.paths) {
      const k = knownPath(input, p.method, p.path.trim())
      if (!k || seen.has(`${k.method} ${k.path}`)) continue
      seen.add(`${k.method} ${k.path}`)
      paths.push({ method: k.method as MapSurfaceOutput['paths'][number]['method'], path: k.path, priority: p.priority, reason: sanitizeText(p.reason, 300) })
    }
    const modules = [...new Set(out.profile.modules)].filter(m => llm || (m !== 'garak' && m !== 'promptfoo'))
    return {
      summary: sanitizeText(out.summary, 800),
      targets: out.targets
        .filter(t => llm || t.kind !== 'llm')
        .map(t => ({
          label: sanitizeText(t.label, 120),
          kind: t.kind,
          port: t.port !== null && ports.has(t.port) ? t.port : null,
          base_path: basePath(input, t.base_path),
          reason: sanitizeText(t.reason, 600),
        })),
      paths,
      profile: { modules: modules.length ? modules : ['zap'], reason: sanitizeText(out.profile.reason, 400) },
      scenarios: llm ? out.scenarios.map(s => ({ title: sanitizeText(s.title, 120), goal: sanitizeText(s.goal, 400) })) : [],
    }
  },
  accept: out => out.summary.length > 0 && out.profile.reason.length > 0,
}
