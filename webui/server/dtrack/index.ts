// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1 : pilotage de Dependency-Track depuis la console.
//
// La console ne joint jamais Dependency-Track. Elle dépose manage-dtrack
// {action: sync | cleanup} et lit l'état que le helper publie dans
// /var/lib/scanoria/dtrack/status.json : version, mesures du portefeuille,
// projets créés par Scanoria (clé scanoria-<12 hex de l'uuid du projet>) et
// leurs versions, autres projets (comptés seulement), politiques, dernier
// nettoyage. La synchronisation est automatique, toutes les heures (principe
// 8). Le nettoyage supprime des données : il n'est jamais automatique, un
// administrateur le lance après confirmation dans une modale.

import { readFile } from 'node:fs/promises'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import type { ConsoleConfig } from '../utils/config'
import { readModulesState, type InstalledModule } from '../utils/catalog'
import { submitRequest, type Requester } from '../utils/requests'
import { writeAudit, type AuditActor } from '../utils/audit'

export const DTRACK_MODULE = 'dependency-track'
export const DTRACK_ACTIONS = ['sync', 'cleanup'] as const
export type DtrackAction = typeof DTRACK_ACTIONS[number]
/** Versions gardées par projet au nettoyage (défaut sûr, sans réglage). */
export const DEFAULT_KEEP_VERSIONS = 20
/** Période des demandes automatiques. */
export const SYNC_EVERY_MS = 60 * 60 * 1000

export const dtrackActionSchema = z.strictObject({ action: z.enum(DTRACK_ACTIONS) })

const count = z.int().min(0).catch(0)
const metricsSchema = z.object({
  critical: count, high: count, medium: count, low: count, unassigned: count,
  vulnerabilities: count, components: count, vulnerableComponents: count, suppressed: count,
  findingsTotal: count, findingsAudited: count,
  policyViolationsTotal: count, policyViolationsFail: count, policyViolationsWarn: count, policyViolationsInfo: count,
  policyViolationsSecurityTotal: count, policyViolationsLicenseTotal: count, policyViolationsOperationalTotal: count,
  inheritedRiskScore: z.number().min(0).catch(0),
}).partial()
const portfolioSchema = metricsSchema.extend({ projects: count, vulnerableProjects: count }).partial()

const versionSchema = z.object({
  uuid: z.uuid(),
  version: z.string().max(200),
  active: z.boolean().catch(true),
  last_bom_import: z.string().max(40).nullable().catch(null),
  metrics: metricsSchema.catch({}),
})
const projectSchema = z.object({
  key: z.string().regex(/^scanoria-[0-9a-f]{12}$/),
  versions_total: count,
  /** Toutes les versions portent le tag « scanoria » (seules candidates au nettoyage). */
  tagged: z.boolean().catch(false),
  versions: z.array(versionSchema).max(50),
})
const policySchema = z.object({
  name: z.string().max(200),
  operator: z.string().max(10).nullable().catch(null),
  violation_state: z.string().max(10).nullable().catch(null),
  conditions: count,
  subjects: z.array(z.string().max(40)).max(10).catch([]),
  projects: count,
  global: z.boolean().catch(false),
})
const cleanupSchema = z.object({
  at: z.string().max(40), orphans: count, versions: count, failed: count, left: count, keep_versions: count,
})

export const dtrackStatusSchema = z.object({
  version: z.literal(1),
  at: z.string().max(40),
  reachable: z.boolean(),
  dt_version: z.string().max(40).nullable().optional(),
  admin_known: z.boolean().optional(),
  scan_key: z.object({
    valid: z.boolean(),
    renewed: z.boolean().catch(false),
    permissions: z.array(z.string().max(60)).max(50).nullable().catch(null),
  }).optional(),
  portfolio: portfolioSchema.nullable().catch(null).optional(),
  projects: z.array(projectSchema.nullable().catch(null)).max(500).catch([]).optional(),
  scanoria_projects: count.optional(),
  other_projects: count.optional(),
  truncated: z.boolean().catch(false).optional(),
  policies: z.array(policySchema.nullable().catch(null)).max(100).nullable().catch(null).optional(),
  keep_versions: count.optional(),
  last_cleanup: cleanupSchema.nullable().catch(null).optional(),
  error: z.object({ code: z.string().max(60), message: z.string().max(400) }).nullable().optional(),
})
export type DtrackStatus = z.infer<typeof dtrackStatusSchema>

/** Droits que l'équipe d'analyse doit avoir (dtrack.py) : un écart est signalé. */
export const SCAN_TEAM_PERMISSIONS = ['BOM_UPLOAD', 'PROJECT_CREATION_UPLOAD', 'VIEW_PORTFOLIO', 'VIEW_VULNERABILITY', 'VIEW_POLICY_VIOLATION']

export const statusFile = (cfg: ConsoleConfig) => cfg.dtrackStatusFile ?? '/var/lib/scanoria/dtrack/status.json'

export async function readDtrackStatus(path: string): Promise<DtrackStatus | null> {
  let raw: string
  try {
    raw = await readFile(path, 'utf8')
  }
  catch {
    return null
  }
  if (raw.length > 4 * 1024 * 1024) return null
  try {
    const p = dtrackStatusSchema.safeParse(JSON.parse(raw))
    return p.success ? p.data : null
  }
  catch {
    return null
  }
}

/** Clé du projet dans Dependency-Track (même calcul que svcnet.project_key). */
export function projectKey(projectId: string): string {
  return `scanoria-${projectId.replaceAll('-', '').slice(0, 12)}`
}

export interface ProjectRef { id: string, slug: string, name: string }
export interface DtrackProjectView {
  key: string
  tagged: boolean
  project: ProjectRef | null
  versions_total: number
  versions: z.infer<typeof versionSchema>[]
  latest: z.infer<typeof versionSchema> | null
}
export interface DtrackHealth { level: 'ok' | 'warning' | 'error', reasons: string[] }
export interface DtrackView {
  installed: boolean
  enabled: boolean
  healthy: boolean
  url: string | null
  status: DtrackStatus | null
  stale: boolean
  health: DtrackHealth
  projects: DtrackProjectView[]
  orphans: number
  missing_permissions: string[]
  pending: { id: string, action: DtrackAction } | null
  last_request: { action: DtrackAction, status: string, code: string | null, message: string | null, finished_at: string | null } | null
  keep_versions: number
}

/** Diagnostic de l'état publié (raisons stables, traduites par la console). */
export function healthOf(mod: { healthy: boolean, enabled: boolean }, st: DtrackStatus | null, stale: boolean, missing: string[]): DtrackHealth {
  const reasons: string[] = []
  if (!mod.enabled) reasons.push('disabled')
  else if (!mod.healthy) reasons.push('unhealthy')
  if (!st) reasons.push('no-status')
  else {
    if (!st.reachable) reasons.push('unreachable')
    if (st.admin_known === false) reasons.push('admin-unknown')
    if (st.scan_key && !st.scan_key.valid) reasons.push('scan-key-invalid')
    if (missing.length) reasons.push('permissions')
    if (stale) reasons.push('stale')
    if (st.truncated) reasons.push('truncated')
    if (st.last_cleanup && (st.last_cleanup.failed > 0 || st.last_cleanup.left > 0)) reasons.push('cleanup-incomplete')
  }
  const errors = ['disabled', 'unhealthy', 'unreachable', 'scan-key-invalid']
  const level = reasons.some(r => errors.includes(r)) ? 'error' : (reasons.length ? 'warning' : 'ok')
  return { level, reasons }
}

export function buildView(input: {
  installed: InstalledModule | undefined
  status: DtrackStatus | null
  projects: ProjectRef[]
  pending: DtrackView['pending']
  lastRequest: DtrackView['last_request']
  now?: number
}): DtrackView {
  const mod = input.installed
  const st = input.status
  const byKey = new Map(input.projects.map(p => [projectKey(p.id), p]))
  const now = input.now ?? Date.now()
  const at = st ? Date.parse(st.at) : Number.NaN
  // Synchronisation horaire : au-delà de trois heures, l'état affiché est ancien.
  const stale = st ? !Number.isFinite(at) || now - at > 3 * SYNC_EVERY_MS : false
  const projects: DtrackProjectView[] = (st?.projects ?? [])
    .filter((p): p is NonNullable<typeof p> => p !== null)
    .map(p => ({ key: p.key, tagged: p.tagged, project: byKey.get(p.key) ?? null, versions_total: p.versions_total, versions: p.versions, latest: p.versions[0] ?? null }))
    // Projets rattachés par nom, puis orphelins par clé.
    .sort((a, b) => Number(!a.project) - Number(!b.project) || (a.project?.name ?? a.key).localeCompare(b.project?.name ?? b.key))
  const perms = st?.scan_key?.permissions
  const missing = Array.isArray(perms) ? SCAN_TEAM_PERMISSIONS.filter(p => !perms.includes(p)) : []
  const healthy = mod?.status === 'healthy'
  const enabled = mod?.enabled === true
  return {
    installed: Boolean(mod),
    enabled,
    healthy,
    url: mod?.route?.url ?? null,
    status: st,
    stale,
    health: healthOf({ healthy, enabled }, st, stale, missing),
    projects,
    // Seuls les projets marqués « scanoria » sont supprimés au nettoyage.
    orphans: projects.filter(p => !p.project && p.tagged).length,
    missing_permissions: missing,
    pending: input.pending,
    last_request: input.lastRequest,
    keep_versions: st?.keep_versions || DEFAULT_KEEP_VERSIONS,
  }
}

async function pendingRequest(db: Queryable): Promise<DtrackView['pending']> {
  const { rows } = await db.query<{ id: string, action: DtrackAction }>(
    `SELECT id, params->>'action' AS action FROM helper_requests
      WHERE type = 'manage-dtrack' AND status IN ('pending', 'running') AND created_at > now() - interval '1 hour'
      ORDER BY created_at DESC LIMIT 1`,
  )
  return rows[0] ?? null
}

async function lastRequest(db: Queryable): Promise<DtrackView['last_request']> {
  const { rows } = await db.query<{ action: DtrackAction, status: string, code: string | null, message: string | null, finished_at: Date | null }>(
    `SELECT params->>'action' AS action, status, code, message, finished_at FROM helper_requests
      WHERE type = 'manage-dtrack' AND status NOT IN ('pending', 'running')
      ORDER BY created_at DESC LIMIT 1`,
  )
  const r = rows[0]
  if (!r) return null
  return { action: r.action, status: r.status, code: r.code, message: r.message ? r.message.slice(0, 400) : null, finished_at: r.finished_at ? r.finished_at.toISOString() : null }
}

export async function getDtrackView(db: Queryable, cfg: ConsoleConfig): Promise<DtrackView> {
  const [mods, status, projects, pending, last] = await Promise.all([
    readModulesState(cfg.modulesStateFile),
    readDtrackStatus(statusFile(cfg)),
    db.query<ProjectRef>(`SELECT id::text AS id, slug, name FROM projects`).then(r => r.rows),
    pendingRequest(db),
    lastRequest(db),
  ])
  return buildView({ installed: mods.modules.find(m => m.id === DTRACK_MODULE), status, projects, pending, lastRequest: last })
}

export class DtrackError extends Error {
  constructor(public status: number, public code: 'E_PRECONDITION' | 'E_HELPER_BUSY') {
    super(code)
  }
}

export const SYSTEM_REQUESTER: Requester = { userId: 0, username: 'system' }
const SYSTEM_ACTOR: AuditActor = { type: 'system', username: 'system' }

/** Dépose manage-dtrack ; refusé si Dependency-Track n'est pas sain et actif, ou si une demande est en cours. */
export async function requestDtrack(db: Queryable, cfg: ConsoleConfig, installed: InstalledModule | undefined, action: DtrackAction,
  ctx: { actor: AuditActor, requester: Requester }): Promise<{ requestId: string }> {
  if (!installed || installed.status !== 'healthy' || !installed.enabled) throw new DtrackError(409, 'E_PRECONDITION')
  if (await pendingRequest(db)) throw new DtrackError(409, 'E_HELPER_BUSY')
  const req = await submitRequest(db, cfg.requestsDir, 'manage-dtrack', { action, keep_versions: DEFAULT_KEEP_VERSIONS }, ctx.requester)
  await writeAudit(db, {
    actor: ctx.actor, action: `dtrack.${action}`, outcome: 'success', targetType: 'module', targetId: DTRACK_MODULE,
    requestId: req.id, details: { keep_versions: DEFAULT_KEEP_VERSIONS },
  })
  return { requestId: req.id }
}

/** Dernière demande déposée (toute action, toute origine : un nettoyage synchronise aussi), ou null. */
async function lastAt(db: Queryable): Promise<number | null> {
  const { rows } = await db.query<{ created_at: Date }>(
    `SELECT created_at FROM helper_requests WHERE type = 'manage-dtrack' ORDER BY created_at DESC LIMIT 1`,
  )
  return rows[0] ? rows[0].created_at.getTime() : null
}

/**
 * Passe périodique : synchronisation toutes les heures tant que
 * Dependency-Track est installé, sain et actif ; rien sinon. Jamais de
 * nettoyage automatique (suppression : confirmation d'un administrateur).
 */
export async function dtrackTick(db: Queryable, cfg: ConsoleConfig, now = Date.now()): Promise<DtrackAction | null> {
  const mods = await readModulesState(cfg.modulesStateFile)
  const installed = mods.modules.find(m => m.id === DTRACK_MODULE)
  if (!installed || installed.status !== 'healthy' || !installed.enabled) return null
  if (await pendingRequest(db)) return null
  const last = await lastAt(db)
  if (last !== null && now - last < SYNC_EVERY_MS) return null
  await requestDtrack(db, cfg, installed, 'sync', { actor: SYSTEM_ACTOR, requester: SYSTEM_REQUESTER })
  return 'sync'
}
