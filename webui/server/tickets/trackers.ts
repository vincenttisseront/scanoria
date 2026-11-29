// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H9 (0.9, chantier B) : gestionnaires de tickets.
// - Par défaut (principe 8), un projet d'une forge utilise les tickets de
//   cette forge : la ligne ticket_trackers de la forge est créée d'elle-même
//   la première fois, et la console affiche ce choix automatique et pourquoi.
// - Jira se déclare dans Système > Tickets (URL HTTPS, jeton porteur chiffré,
//   type de ticket), puis se choisit par projet avec la clé du projet Jira.
// - Droit manquant (401/403 à l'écriture, application GitHub sans droit
//   « issues: write ») : plus aucune écriture, signalé une fois (audit) et
//   affiché, jusqu'à la vérification demandée par un administrateur.

import type { Queryable } from '../utils/db'
import { decryptSecret, encryptSecret, rotateSecret, deleteSecret, secretInfo } from '../utils/secrets'
import { writeAudit, type AuditActor } from '../utils/audit'
import { forgeAccess, forgeClient, getForge, type ForgeRow } from '../forges'
import { getForgeApp } from '../forges/apps'
import { ForgeError, normalizeBaseUrl, forgeGetJson } from '../forges/http'
import { forgeLocale } from '../forges/publish'
import { forgeTicketClient } from '../forges/tickets'
import { checkFullName } from '../forges/types'
import { jiraClient, JIRA_PROJECT_RE } from './jira'
import type { TicketClient, TrackerKind } from './client'
import type { TicketLocale } from './render'

export const MISSING_PERMISSION = 'missing-permission'
export const SEVERITY_LEVELS = ['critical', 'high', 'medium', 'low', 'info'] as const
export const MIN_SEVERITY_CHOICES = [...SEVERITY_LEVELS, 'off'] as const
export type MinSeverity = (typeof MIN_SEVERITY_CHOICES)[number]

export interface TrackerConfig {
  /** Jira : type de ticket créé. */
  issue_type?: string
  /** Langue des tickets (par défaut, celle des publications de forge). */
  locale?: TicketLocale
  /** Ligne créée d'elle-même pour la forge (principe 8). */
  auto?: boolean
}

export interface TrackerRow {
  id: string
  kind: TrackerKind
  name: string
  forge_id: string | null
  base_url: string | null
  credential_id: string | null
  config: TrackerConfig
  enabled: boolean
  last_error: string | null
  created_at: string
}

const TS = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
const COLUMNS = `t.id::text, t.kind, t.name, t.forge_id::text, t.base_url, t.credential_id::text, t.config, t.enabled, t.last_error, ${TS('t.created_at')} AS created_at`

export async function getTracker(db: Queryable, id: string): Promise<TrackerRow | null> {
  const r = await db.query<TrackerRow>(`SELECT ${COLUMNS} FROM ticket_trackers t WHERE t.id = $1`, [id])
  return r.rows[0] ?? null
}

export function trackerLocale(t: Pick<TrackerRow, 'config'>): TicketLocale {
  return t.config?.locale === 'en' || t.config?.locale === 'fr' ? t.config.locale : forgeLocale()
}

/** Gestionnaire de la forge : créé d'elle-même la première fois (principe 8). */
export async function ensureForgeTracker(db: Queryable, forge: Pick<ForgeRow, 'id' | 'kind' | 'name'>): Promise<TrackerRow> {
  const find = async () => (await db.query<TrackerRow>(
    `SELECT ${COLUMNS} FROM ticket_trackers t WHERE t.forge_id = $1 AND t.kind = $2 ORDER BY t.created_at, t.id LIMIT 1`, [forge.id, forge.kind])).rows[0]
  const existing = await find()
  if (existing) return existing
  const base = `${forge.name}`.slice(0, 90)
  for (const name of [base, `${base} (${forge.id.slice(0, 8)})`]) {
    const ins = await db.query(
      `INSERT INTO ticket_trackers (kind, name, forge_id, config) VALUES ($1, $2, $3, '{"auto": true}'::jsonb)
       ON CONFLICT (name) DO NOTHING`, [forge.kind, name, forge.id])
    if (ins.rowCount) break
  }
  const row = await find()
  if (!row) throw new Error('E_TRACKER_CREATE')
  return row
}

export type TrackerStatus = 'ok' | 'no-tracker' | 'disabled' | 'missing-permission' | 'no-access' | 'no-key' | 'archived'

export interface ProjectTracker {
  tracker: TrackerRow | null
  /** Choisi d'office : la forge du projet (aucun gestionnaire désigné). */
  automatic: boolean
  /** Dépôt (forge) ou clé de projet (Jira) où les tickets sont créés. */
  target: string | null
  status: TrackerStatus
  minSeverity: MinSeverity
  aiOptOut: boolean
}

interface ProjectRow {
  id: string
  forge_id: string | null
  repo_full_name: string | null
  ticket_tracker_id: string | null
  ticket_project_key: string | null
  ticket_min_severity: MinSeverity
  ai_opt_out: boolean
  archived_at: string | null
}

async function githubAppLacksIssues(db: Queryable, forgeId: string): Promise<boolean> {
  const app = await getForgeApp(db, forgeId)
  return app?.kind === 'github-app' && app.permissions?.issues !== 'write'
}

/** Gestionnaire effectif d'un projet, sans rien écrire hors de la ligne d'office de sa forge. */
export async function projectTracker(db: Queryable, projectId: string): Promise<ProjectTracker | null> {
  const r = await db.query<ProjectRow>(
    `SELECT id::text, forge_id::text, repo_full_name, ticket_tracker_id::text, ticket_project_key, ticket_min_severity, ai_opt_out, archived_at::text
       FROM projects WHERE id = $1`, [projectId])
  const p = r.rows[0]
  if (!p) return null
  const base = { minSeverity: p.ticket_min_severity, aiOptOut: p.ai_opt_out }
  let tracker: TrackerRow | null = null
  let automatic = false
  if (p.ticket_tracker_id) tracker = await getTracker(db, p.ticket_tracker_id)
  else if (p.forge_id) {
    const forge = await getForge(db, p.forge_id)
    if (forge) {
      tracker = await ensureForgeTracker(db, forge)
      automatic = true
    }
  }
  if (!tracker) return { tracker: null, automatic: false, target: null, status: 'no-tracker', ...base }
  let target: string | null
  if (tracker.kind === 'jira') target = p.ticket_project_key && JIRA_PROJECT_RE.test(p.ticket_project_key) ? p.ticket_project_key : null
  else {
    // Un gestionnaire de forge ne sert qu'aux projets de cette forge (jeton de la forge).
    const key = p.ticket_project_key ?? p.repo_full_name
    target = tracker.forge_id === p.forge_id && key && safeRepo(key) ? key : null
  }
  let status: TrackerStatus = 'ok'
  if (p.archived_at) status = 'archived'
  else if (!tracker.enabled) status = 'disabled'
  else if (tracker.last_error === MISSING_PERMISSION) status = 'missing-permission'
  else if (!target) status = tracker.kind === 'jira' ? 'no-key' : 'no-access'
  else if (tracker.kind === 'jira' ? !tracker.credential_id : !(await forgeHasToken(db, tracker.forge_id!))) status = 'no-access'
  else if (tracker.kind === 'github' && (await githubAppLacksIssues(db, tracker.forge_id!))) status = 'missing-permission'
  return { tracker, automatic, target, status, ...base }
}

function safeRepo(name: string): boolean {
  try {
    checkFullName(name)
    return true
  }
  catch {
    return false
  }
}

async function forgeHasToken(db: Queryable, forgeId: string): Promise<boolean> {
  const forge = await getForge(db, forgeId)
  if (!forge) return false
  return !!forge.credential_id || (await getForgeApp(db, forge.id))?.kind === 'github-app'
}

/** Client du gestionnaire pour la cible du projet (jeton déchiffré côté serveur seulement). */
export async function openTicketClient(db: Queryable, tracker: TrackerRow, target: string, consoleUrl: string | null): Promise<TicketClient> {
  if (tracker.kind === 'jira') {
    if (!tracker.base_url || !tracker.credential_id) throw new ForgeError('E_FORGE_AUTH')
    const token = (await decryptSecret(db, tracker.credential_id)).value
    return jiraClient({ base_url: tracker.base_url, token, project: target, issueType: tracker.config?.issue_type ?? null, consoleUrl })
  }
  const forge = tracker.forge_id ? await getForge(db, tracker.forge_id) : null
  if (!forge) throw new ForgeError('E_FORGE_NOT_FOUND')
  const access = await forgeAccess(db, forge)
  if (!access.token) throw new ForgeError('E_FORGE_AUTH')
  return forgeTicketClient(access, target, { consoleUrl })
}

/**
 * Droit manquant : plus aucune écriture par ce gestionnaire. Signalé une fois
 * (une ligne d'audit au passage de l'état), affiché dans la console.
 */
export async function markMissingPermission(db: Queryable, trackerId: string, detail: string): Promise<boolean> {
  const r = await db.query(
    `UPDATE ticket_trackers SET last_error = $2 WHERE id = $1 AND last_error IS DISTINCT FROM $2`, [trackerId, MISSING_PERMISSION])
  if (!r.rowCount) return false
  await writeAudit(db, {
    actor: { type: 'system' }, action: 'tickets.permission-missing', outcome: 'failure', targetType: 'ticket-tracker', targetId: trackerId,
    details: { detail: detail.slice(0, 200) },
  })
  return true
}

/** Erreur passagère ou autre que les droits : gardée pour l'affichage, sans bloquer les écritures. */
export async function noteTrackerError(db: Queryable, trackerId: string, code: string): Promise<void> {
  await db.query(
    `UPDATE ticket_trackers SET last_error = $2 WHERE id = $1 AND last_error IS DISTINCT FROM $3`, [trackerId, code.slice(0, 200), MISSING_PERMISSION])
}

export async function clearTrackerError(db: Queryable, trackerId: string): Promise<void> {
  await db.query('UPDATE ticket_trackers SET last_error = NULL WHERE id = $1 AND last_error IS NOT NULL', [trackerId])
}

// ---------------------------------------------------------------- Console

export interface TrackerView extends Omit<TrackerRow, 'credential_id'> {
  forge_name: string | null
  token: { hint: string, rotated_at: string | null } | null
  projects: number
  open_tickets: number
}

export async function listTrackers(db: Queryable): Promise<TrackerView[]> {
  // Gestionnaires des forges connues : créés d'office, pour être affichés et désactivables.
  const forges = await db.query<ForgeRow>(`SELECT id::text, kind, name FROM forges ORDER BY name`)
  for (const f of forges.rows) {
    try {
      await ensureForgeTracker(db, f)
    }
    catch {
      // Ligne d'office impossible à créer (nom pris) : la forge reste listée sans elle.
    }
  }
  const r = await db.query<TrackerRow & { forge_name: string | null, projects: number, open_tickets: number }>(
    `SELECT ${COLUMNS}, f.name AS forge_name,
            (SELECT count(*)::int FROM projects p WHERE p.archived_at IS NULL
                AND (p.ticket_tracker_id = t.id OR (p.ticket_tracker_id IS NULL AND t.forge_id IS NOT NULL AND p.forge_id = t.forge_id))) AS projects,
            (SELECT count(*)::int FROM tickets k WHERE k.tracker_id = t.id AND k.state = 'open') AS open_tickets
       FROM ticket_trackers t LEFT JOIN forges f ON f.id = t.forge_id
      ORDER BY t.kind = 'jira', t.name, t.id`)
  const out: TrackerView[] = []
  for (const { credential_id, ...row } of r.rows) {
    const info = await secretInfo(db, credential_id)
    out.push({ ...row, token: info ? { hint: info.hint, rotated_at: info.rotated_at } : null })
  }
  return out
}

export interface JiraTrackerInput {
  name: string
  base_url: string
  token: string
  issue_type?: string | null
  locale?: TicketLocale | null
}

export class TrackerError extends Error {
  constructor(public code: 'E_VALIDATION' | 'E_EXISTS' | 'E_NOT_FOUND' | 'E_PRECONDITION') {
    super(code)
  }
}

function jiraConfig(input: { issue_type?: string | null, locale?: TicketLocale | null }, base: TrackerConfig = {}): TrackerConfig {
  const c: TrackerConfig = { ...base }
  if (input.issue_type !== undefined) {
    if (input.issue_type) c.issue_type = input.issue_type
    else delete c.issue_type
  }
  if (input.locale !== undefined) {
    if (input.locale) c.locale = input.locale
    else delete c.locale
  }
  return c
}

export async function createJiraTracker(db: Queryable, input: JiraTrackerInput, actor: AuditActor & { userId?: number }): Promise<TrackerRow> {
  let base: string
  try {
    base = normalizeBaseUrl(input.base_url)
  }
  catch {
    throw new TrackerError('E_VALIDATION')
  }
  const credentialId = await encryptSecret(db, { kind: 'tracker-token', value: input.token, createdBy: actor.userId ?? null })
  const r = await db.query<{ id: string }>(
    `INSERT INTO ticket_trackers (kind, name, base_url, credential_id, config, created_by)
     VALUES ('jira', $1, $2, $3, $4, $5) ON CONFLICT (name) DO NOTHING RETURNING id::text`,
    [input.name, base, credentialId, JSON.stringify(jiraConfig(input)), actor.userId ?? null])
  if (!r.rows[0]) {
    await deleteSecret(db, credentialId)
    throw new TrackerError('E_EXISTS')
  }
  await writeAudit(db, { actor, action: 'tickets.tracker-create', outcome: 'success', targetType: 'ticket-tracker', targetId: r.rows[0].id, details: { kind: 'jira', name: input.name, base_url: base } })
  return (await getTracker(db, r.rows[0].id))!
}

export interface TrackerPatch {
  enabled?: boolean
  name?: string
  token?: string
  issue_type?: string | null
  locale?: TicketLocale | null
}

export async function updateTracker(db: Queryable, id: string, patch: TrackerPatch, actor: AuditActor): Promise<TrackerRow> {
  const cur = await getTracker(db, id)
  if (!cur) throw new TrackerError('E_NOT_FOUND')
  if (cur.kind !== 'jira' && (patch.token !== undefined || patch.issue_type !== undefined || patch.name !== undefined)) throw new TrackerError('E_VALIDATION')
  if (patch.token !== undefined) {
    if (cur.credential_id) await rotateSecret(db, cur.credential_id, patch.token)
    else {
      const cid = await encryptSecret(db, { kind: 'tracker-token', value: patch.token })
      await db.query('UPDATE ticket_trackers SET credential_id = $2 WHERE id = $1', [id, cid])
    }
  }
  const config = jiraConfig(patch, cur.config)
  try {
    await db.query(
      `UPDATE ticket_trackers SET enabled = COALESCE($2, enabled), name = COALESCE($3, name), config = $4,
              last_error = CASE WHEN $5 THEN NULL ELSE last_error END
        WHERE id = $1`,
      [id, patch.enabled ?? null, patch.name ?? null, JSON.stringify(config), patch.token !== undefined])
  }
  catch (err) {
    if ((err as { code?: string }).code === '23505') throw new TrackerError('E_EXISTS')
    throw err
  }
  await writeAudit(db, {
    actor, action: 'tickets.tracker-update', outcome: 'success', targetType: 'ticket-tracker', targetId: id,
    details: { enabled: patch.enabled ?? null, name: patch.name ?? null, credential_rotated: patch.token !== undefined, issue_type: patch.issue_type ?? null, locale: patch.locale ?? null },
  })
  return (await getTracker(db, id))!
}

/** Suppression : Jira seulement, jamais tant qu'un projet le désigne ou qu'un ticket y est suivi (le désactiver suffit). */
export async function deleteTracker(db: Queryable, id: string, actor: AuditActor): Promise<void> {
  const cur = await getTracker(db, id)
  if (!cur) throw new TrackerError('E_NOT_FOUND')
  if (cur.kind !== 'jira') throw new TrackerError('E_PRECONDITION')
  // Ni projet qui le désigne, ni ticket suivi : supprimer ses tickets ferait
  // recréer ailleurs ceux de résultats qui en ont déjà un (jamais deux).
  const used = await db.query(
    'SELECT 1 FROM projects WHERE ticket_tracker_id = $1 UNION ALL SELECT 1 FROM tickets WHERE tracker_id = $1 LIMIT 1', [id])
  if (used.rowCount) throw new TrackerError('E_PRECONDITION')
  await db.query('DELETE FROM ticket_trackers WHERE id = $1', [id])
  if (cur.credential_id) await deleteSecret(db, cur.credential_id)
  await writeAudit(db, { actor, action: 'tickets.tracker-delete', outcome: 'success', targetType: 'ticket-tracker', targetId: id, details: { name: cur.name } })
}

export interface CheckResult {
  ok: boolean
  code: string | null
}

/**
 * Vérification demandée par un administrateur : lecture seule (compte du
 * jeton). Réussie, elle lève le « droit manquant » : la prochaine écriture
 * dira si le droit a vraiment été accordé.
 */
export async function checkTracker(db: Queryable, id: string, actor: AuditActor): Promise<CheckResult> {
  const cur = await getTracker(db, id)
  if (!cur) throw new TrackerError('E_NOT_FOUND')
  let result: CheckResult
  try {
    if (cur.kind === 'jira') {
      if (!cur.base_url || !cur.credential_id) throw new ForgeError('E_FORGE_AUTH')
      const token = (await decryptSecret(db, cur.credential_id)).value
      await forgeGetJson(`${normalizeBaseUrl(cur.base_url)}/rest/api/2/myself`, { token, authScheme: 'Bearer', maxBytes: 256 * 1024 })
    }
    else {
      const forge = cur.forge_id ? await getForge(db, cur.forge_id) : null
      if (!forge) throw new ForgeError('E_FORGE_NOT_FOUND')
      if (forge.kind === 'github' && (await githubAppLacksIssues(db, forge.id))) throw new ForgeError('E_FORGE_AUTH', 403)
      await forgeClient(await forgeAccess(db, forge)).check()
    }
    await clearTrackerError(db, id)
    result = { ok: true, code: null }
  }
  catch (err) {
    const code = err instanceof ForgeError ? err.code : 'E_FORGE_RESPONSE'
    if (code === 'E_FORGE_AUTH') await markMissingPermission(db, id, 'check')
    else await noteTrackerError(db, id, code)
    result = { ok: false, code }
  }
  await writeAudit(db, { actor, action: 'tickets.tracker-check', outcome: result.ok ? 'success' : 'failure', targetType: 'ticket-tracker', targetId: id, details: { code: result.code } })
  return result
}

export interface ProjectTicketSettings {
  tracker_id: string | null
  project_key: string | null
  min_severity: MinSeverity
}

export async function setProjectTicketSettings(db: Queryable, projectId: string, s: ProjectTicketSettings, actor: AuditActor): Promise<void> {
  let jira = false
  if (s.tracker_id) {
    const t = await getTracker(db, s.tracker_id)
    jira = t?.kind === 'jira'
    if (!t) throw new TrackerError('E_NOT_FOUND')
    if (t.kind === 'jira' && !(s.project_key && JIRA_PROJECT_RE.test(s.project_key))) throw new TrackerError('E_VALIDATION')
    if (t.kind !== 'jira') {
      const p = await db.query<{ forge_id: string | null }>('SELECT forge_id::text FROM projects WHERE id = $1', [projectId])
      if (p.rows[0]?.forge_id !== t.forge_id) throw new TrackerError('E_VALIDATION')
    }
  }
  // Sans Jira, la clé désigne un autre dépôt de la même forge (tickets centralisés).
  if (s.project_key && !jira && !safeRepo(s.project_key)) throw new TrackerError('E_VALIDATION')
  const r = await db.query(
    'UPDATE projects SET ticket_tracker_id = $2, ticket_project_key = $3, ticket_min_severity = $4 WHERE id = $1',
    [projectId, s.tracker_id, s.project_key, s.min_severity])
  if (!r.rowCount) throw new TrackerError('E_NOT_FOUND')
  await writeAudit(db, { actor, action: 'tickets.project-settings', outcome: 'success', targetType: 'project', targetId: projectId, details: { ...s } })
}
