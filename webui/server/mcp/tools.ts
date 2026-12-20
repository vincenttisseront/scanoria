// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.0 (M3) : outils MCP en lecture. Chaque outil appelle les mêmes fonctions
// que la route REST correspondante (mêmes requêtes, mêmes bornes), après le
// contrôle de visibilité de access.ts. Aucun outil n'écrit quoi que ce soit :
// les outils d'action (lancer une analyse, demander une exception) arrivent en
// 1.4.2, et aucun outil n'approuvera, ne triera ni ne réglera jamais (J15).

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { hasRole, type Role } from '#shared/schemas'
import { listProjects, getProject, type ProjectRow } from '../projects/service'
import { getScan, listScans, scanListQuery } from '../scans/api'
import { getScanVerdict } from '../gates/verdict'
import { getFinding, listFindings } from '../findings/triage'
import { findingQuerySchema } from '../findings/schemas'
import { groupOf } from '../findings/correlation'
import { findingPaths } from '../sbom/paths'
import { criticalView, findingAttackPaths } from '../critical/view'
import { componentQuerySchema, searchComponents } from '../sbom/search'
import { getRelease } from '../release/api'
import { latestOutput } from '../ai/console'
import { NOT_FOUND, McpToolError, assertVisible, resolveProject, visibleProjectIds } from './access'
import type { McpCaller, McpScope } from './tokens'

export interface ToolContext {
  db: Queryable
  caller: McpCaller
}

export interface ToolResult {
  data: unknown
  /** Projet concerné, pour le journal des appels. */
  projectId?: string | null
}

export interface ToolDef {
  name: string
  title: { fr: string, en: string }
  description: { fr: string, en: string }
  scope: McpScope
  role: Role
  input: z.ZodObject
  run: (ctx: ToolContext, args: Record<string, unknown>) => Promise<ToolResult>
}

const projectArg = z.string().trim().min(1).max(100).describe('Project slug or id (see list_projects)')
const uuidArg = z.string().regex(/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/)

/** Vue compacte d'un projet : rien de l'accès à la forge (identifiants, clés d'hôte, adresse du dépôt). */
export function mcpProject(p: ProjectRow) {
  return {
    id: p.id,
    slug: p.slug,
    name: p.name,
    source_kind: p.source_kind,
    forge_kind: p.forge_kind,
    repo_full_name: p.repo_full_name,
    default_branch: p.default_branch,
    tracked_branches: p.tracked_branches,
    profile: p.profile_slug,
    gate: p.gate_slug,
    spdx_license: p.spdx_license,
    last_scan: p.last_scan,
    created_at: p.created_at,
  }
}

async function explanation(db: Queryable, kind: 'explain-finding' | 'explain-verdict', subjectId: string, locale: 'fr' | 'en') {
  const out = await latestOutput(db, { kind, subject_id: subjectId }, locale).catch(() => null)
  const t = out?.task
  if (!t || t.status !== 'done' || !t.output) return null
  return { proposed_by_ai: true, model: t.model, model_digest: t.model_digest, generated_at: t.generated_at, output: t.output }
}

export const TOOLS: ToolDef[] = [
  {
    name: 'list_projects',
    title: { fr: 'Lister les projets', en: 'List projects' },
    description: {
      fr: 'Projets analysés par Scanoria que ce jeton peut voir, avec leur profil, leur quality gate et leur dernière analyse.',
      en: 'Projects analysed by Scanoria that this token can see, with their profile, quality gate and last scan.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({}),
    async run({ db, caller }) {
      const visible = await visibleProjectIds(db, caller)
      const items = (await listProjects(db, { archived: false })).filter(p => visible.has(p.id)).map(mcpProject)
      return { data: { items } }
    },
  },
  {
    name: 'get_project',
    title: { fr: 'Lire un projet', en: 'Get a project' },
    description: {
      fr: 'Détail d\'un projet : branches suivies, profil, quality gate, dernière analyse et son verdict.',
      en: 'Project details: tracked branches, profile, quality gate, last scan and its verdict.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({ project: projectArg }),
    async run({ db, caller }, a) {
      const id = await resolveProject(db, caller, String(a.project))
      const p = await getProject(db, id)
      if (!p) throw NOT_FOUND()
      return { data: { project: mcpProject(p) }, projectId: id }
    },
  },
  {
    name: 'list_scans',
    title: { fr: 'Lister les analyses', en: 'List scans' },
    description: {
      fr: 'Analyses d\'un projet, les plus récentes d\'abord, avec leur état et leur verdict.',
      en: 'Scans of a project, newest first, with their status and verdict.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({
      project: projectArg,
      status: z.enum(['queued', 'dispatched', 'running', 'ingesting', 'done', 'error', 'cancelled', 'active']).optional(),
      limit: z.number().int().min(1).max(50).default(20),
      offset: z.number().int().min(0).max(10_000).default(0),
    }),
    async run({ db, caller }, a) {
      const id = await resolveProject(db, caller, String(a.project))
      const q = scanListQuery.parse({ project: id, status: a.status, limit: a.limit, offset: a.offset })
      return { data: await listScans(db, q), projectId: id }
    },
  },
  {
    name: 'get_scan',
    title: { fr: 'Lire une analyse', en: 'Get a scan' },
    description: {
      fr: 'État d\'une analyse : référence, commit, outils prévus, couverture (ce qui n\'a pas été analysé), erreur éventuelle.',
      en: 'Scan state: ref, commit, planned tools, coverage (what was not analysed), error if any.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({ scan_id: uuidArg }),
    async run({ db, caller }, a) {
      const scan = await getScan(db, String(a.scan_id).toLowerCase()) as ({ project_id: string } & Record<string, unknown>) | null
      if (!scan) throw NOT_FOUND()
      await assertVisible(db, caller, scan.project_id)
      const { upload_id: _u, ...rest } = scan
      return { data: rest, projectId: scan.project_id }
    },
  },
  {
    name: 'get_verdict',
    title: { fr: 'Lire le verdict', en: 'Get the verdict' },
    description: {
      fr: 'Verdict du quality gate d\'une analyse, avec les raisons et, s\'il est déjà calculé, le verdict expliqué (proposé par IA).',
      en: 'Quality gate verdict of a scan, with its reasons and, when already computed, the explained verdict (proposed by AI).',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({ scan_id: uuidArg }),
    async run({ db, caller }, a) {
      const id = String(a.scan_id).toLowerCase()
      const v = await getScanVerdict(db, id, caller.locale)
      if (!v) throw NOT_FOUND()
      await assertVisible(db, caller, v.project_id)
      const { ai_summary: _s, ...rest } = v
      return { data: { ...rest, explained: await explanation(db, 'explain-verdict', id, caller.locale) }, projectId: v.project_id }
    },
  },
  {
    name: 'list_findings',
    title: { fr: 'Lister les résultats', en: 'List findings' },
    description: {
      fr: 'Résultats unifiés d\'un projet (ou d\'une analyse), triés par priorité. Filtres : gravité, statut, outil, nouveaux seulement, secrets, paquets malveillants, texte. 50 au plus par page.',
      en: 'Unified findings of a project (or of one scan), ordered by priority. Filters: severity, status, tool, new only, secrets, malicious packages, text. At most 50 per page.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({
      project: projectArg,
      scan_id: uuidArg.optional(),
      severity: z.array(z.enum(['critical', 'high', 'medium', 'low', 'info'])).max(5).optional(),
      status: z.array(z.enum(['new', 'confirmed', 'false-positive', 'accepted', 'fixed'])).max(5).optional(),
      tool: z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/).optional(),
      is_new: z.boolean().optional(),
      secret: z.boolean().optional(),
      malicious: z.boolean().optional(),
      q: z.string().trim().min(1).max(200).optional(),
      tests: z.enum(['hide', 'show', 'only']).optional(),
      limit: z.number().int().min(1).max(50).default(20),
      offset: z.number().int().min(0).max(100_000).default(0),
    }),
    async run({ db, caller }, a) {
      const id = await resolveProject(db, caller, String(a.project))
      const { project: _p, ...filters } = a
      const q = findingQuerySchema.parse({ ...filters, project_id: id })
      return { data: await listFindings(db, { ...q, mine: undefined }), projectId: id }
    },
  },
  {
    name: 'get_finding',
    title: { fr: 'Lire un résultat', en: 'Get a finding' },
    description: {
      fr: 'Détail d\'un résultat : règle, emplacement, extrait (secrets masqués), CWE et CVE, priorité, outils qui le confirment, chemins de dépendance et chemins d\'attaque, explication déjà calculée (proposée par IA).',
      en: 'Finding details: rule, location, snippet (secrets masked), CWE and CVE, priority, tools that confirm it, dependency paths and attack paths, explanation already computed (proposed by AI).',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({ finding_id: uuidArg }),
    async run({ db, caller }, a) {
      const id = String(a.finding_id).toLowerCase()
      const f = await getFinding(db, id) as ({ project_id: string } & Record<string, unknown>) | null
      if (!f) throw NOT_FOUND()
      await assertVisible(db, caller, f.project_id)
      const [group, paths, attack, explained] = await Promise.all([
        groupOf(db, id).catch(() => null),
        findingPaths(db, id).catch(() => null),
        findingAttackPaths(db, id).catch(() => null),
        explanation(db, 'explain-finding', id, caller.locale),
      ])
      return { data: { finding: f, group, dependency_paths: paths, attack_paths: attack, explained }, projectId: f.project_id }
    },
  },
  {
    name: 'get_critical_path',
    title: { fr: 'Lire le chemin critique', en: 'Get the critical path' },
    description: {
      fr: 'Chemin critique d\'un projet : zones critiques Z1–Z8, chaînes toxiques et résultats qui les portent, couverture du calcul.',
      en: 'Critical path of a project: critical zones Z1–Z8, toxic chains and the findings that carry them, computation coverage.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({ project: projectArg }),
    async run({ db, caller }, a) {
      const id = await resolveProject(db, caller, String(a.project))
      return { data: await criticalView(db, id), projectId: id }
    },
  },
  {
    name: 'search_components',
    title: { fr: 'Chercher un composant ou une CVE', en: 'Search a component or a CVE' },
    description: {
      fr: 'Recherche transverse : quels projets visibles utilisent tel composant (purl ou nom), telle version, ou sont touchés par telle vulnérabilité (CVE, GHSA, OSV).',
      en: 'Cross-project search: which visible projects use a component (purl or name), a version, or are affected by a vulnerability (CVE, GHSA, OSV).',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({
      purl: z.string().min(5).max(1024).optional(),
      name: z.string().trim().min(1).max(512).optional(),
      ecosystem: z.string().trim().min(1).max(64).optional(),
      version: z.string().trim().min(1).max(256).optional(),
      vuln: z.string().trim().min(3).max(100).optional(),
      project: projectArg.optional(),
      limit: z.number().int().min(1).max(50).default(20),
    }),
    async run({ db, caller }, a) {
      const visible = await visibleProjectIds(db, caller)
      const projectId = a.project ? await resolveProject(db, caller, String(a.project)) : undefined
      const parsed = componentQuerySchema.safeParse({
        purl: a.purl, name: a.name, ecosystem: a.ecosystem, version: a.version, vuln: a.vuln, project_id: projectId, limit: a.limit,
      })
      if (!parsed.success) throw new McpToolError('E_VALIDATION', 'purl, name or vuln is required, in a valid form')
      // Rôle plafonné à operator : jamais la vue d'un administrateur.
      // Recherche limitée aux projets visibles par MCP, avant le plafond de lignes ;
      // le filtre final n'est qu'une défense en profondeur.
      const res = await searchComponents(db, parsed.data, hasRole(caller.role, 'operator') ? 'operator' : 'viewer', [...visible])
      const items = res.items.filter(i => visible.has(i.project.id))
      return { data: { items, truncated: res.truncated }, projectId: projectId ?? null }
    },
  },
  {
    name: 'get_release_report',
    title: { fr: 'Lire un rapport de release', en: 'Get a release report' },
    description: {
      fr: 'Rapport de release d\'une analyse de release : outils et versions, âge des bases, résultats par gravité, exceptions appliquées, verdict, état de la signature.',
      en: 'Release report of a release scan: tools and versions, database age, findings by severity, applied exceptions, verdict, signature state.',
    },
    scope: 'read',
    role: 'viewer',
    input: z.strictObject({ scan_id: uuidArg }),
    async run({ db, caller }, a) {
      const rel = await getRelease(db, String(a.scan_id).toLowerCase())
      if (!rel) throw NOT_FOUND()
      await assertVisible(db, caller, rel.project_id)
      return {
        data: {
          scan_id: rel.scan_id, project: rel.project_slug, tag: rel.tag, commit: rel.commit_sha, status: rel.status,
          report: rel.report, report_sha256: rel.report_sha256, key_fingerprint: rel.key_fingerprint, signed: rel.status === 'signed',
        },
        projectId: rel.project_id,
      }
    },
  },
]

export const TOOL_BY_NAME = new Map(TOOLS.map(t => [t.name, t]))
