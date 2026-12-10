// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Sauvegardes globales (1.0, chantier C, CLAUDE.md § 10, contrat 57), côté
// console. Règles fixes :
//   - seule une personne (users.kind « human ») de rôle admin agit ici ; un
//     jeton d'API, un compte agent ou bot et l'IA n'atteignent rien ;
//   - la clé de sauvegarde (credentials « backup-key ») est rendue UNE SEULE
//     FOIS, dans la réponse qui la crée ; elle n'est utilisée qu'après que
//     l'administrateur a retapé ses derniers caractères (confirmKey). Avant,
//     elle reste « en attente » (réglage BACKUP_PENDING_KEY_SETTING) et le
//     helper, qui ne lit que BACKUP_KEY_SETTING, refuse de sauvegarder ;
//   - le mot de passe SMB et le secret S3 sont chiffrés (clé de la console) ;
//     l'API n'en montre que le nom d'utilisateur et un indice ;
//   - la console ne fait que déposer des demandes (run-backup,
//     restore-backup, test-backup-destination) avec des identifiants : le
//     helper relit lui-même les lignes et déchiffre les secrets.

import { createHash, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { getConfig } from '../utils/config'
import { writeAudit, type AuditActor } from '../utils/audit'
import { decryptSecret, deleteSecret, encryptSecret, rotateSecret, type SecretKind } from '../utils/secrets'
import { submitRequest, type Requester } from '../utils/requests'
import { hasRole, uuidSchema } from '#shared/schemas'
import {
  BACKUP_CONFIG_SCHEMAS, BACKUP_KEY_RE, BACKUP_KEY_SETTING, BACKUP_KINDS, BACKUP_NAME_RE,
  BACKUP_PENDING_KEY_SETTING, BACKUP_STALE_HOURS, RESTORE_TEST_DAYS, S3_ACCESS_KEY_RE, S3_SECRET_RE, SMB_USER_RE,
  compactConfig, type BackupDestination, type BackupHealth, type BackupKeyInfo, type BackupKind, type BackupOverview, type BackupSettings,
  type BackupRun,
} from '#shared/backups'

export type BackupErrorCode = 'E_NOT_FOUND' | 'E_EXISTS' | 'E_VALIDATION' | 'E_FORBIDDEN' | 'E_PRECONDITION'

export class BackupError extends Error {
  constructor(public readonly code: BackupErrorCode, public readonly reason?: string) {
    super(reason ? `${code}: ${reason}` : code)
    this.name = 'BackupError'
  }
}

/** Réglage public qui accompagne la clé confirmée : empreinte et dates, jamais la valeur. */
export const BACKUP_KEY_INFO_SETTING = 'backup.key_info'
/** Heure de la tâche quotidienne (scanoria-backup.timer, plus un délai aléatoire de 45 min au plus). */
export const BACKUP_SCHEDULE_TIME = '01:15'

export interface BackupDeps {
  requestsDir?: string
  requester?: Requester
  now?: Date
}

export type BackupActor = AuditActor & { userId: number }

const ts = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

// ---------------------------------------------------------------------------
// Droits
// ---------------------------------------------------------------------------

/** Seule une personne active de rôle admin (jamais un compte agent ou bot). */
export async function assertHumanAdmin(db: Queryable, userId: number | null | undefined): Promise<{ id: number, username: string }> {
  if (!userId) throw new BackupError('E_FORBIDDEN', 'not-human')
  const { rows } = await db.query<{ username: string, role: 'viewer' | 'operator' | 'admin', kind: string, active: boolean }>(
    `SELECT username, role, kind, is_active AS active FROM users WHERE id = $1`, [userId])
  const u = rows[0]
  if (!u?.active || u.kind !== 'human') throw new BackupError('E_FORBIDDEN', 'not-human')
  if (!hasRole(u.role, 'admin')) throw new BackupError('E_FORBIDDEN', 'not-admin')
  return { id: userId, username: u.username }
}

function requesterOf(actor: AuditActor, deps?: BackupDeps): Requester {
  if (deps?.requester) return deps.requester
  return { userId: actor.userId ?? 0, username: actor.username ?? 'system', ...(actor.ip ? { address: actor.ip } : {}) }
}

// ---------------------------------------------------------------------------
// Clé de sauvegarde
// ---------------------------------------------------------------------------

/** Empreinte publique de la clé, identique à crypt.mjs fingerprint et au compagnon de chaque archive. */
export function backupKeyFingerprint(value: string): string {
  if (!BACKUP_KEY_RE.test(value)) throw new BackupError('E_VALIDATION', 'key')
  const key = Buffer.from(value, 'base64url')
  const fp = Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), Buffer.from('scanoria-backup fingerprint', 'ascii'), 32))
  return createHash('sha256').update(fp).digest('hex').slice(0, 32)
}

interface KeySetting { credential_id: string, fingerprint: string, created_at: string, confirmed_at?: string }

async function readSetting<T>(db: Queryable, key: string): Promise<T | null> {
  const { rows } = await db.query<{ value: T }>('SELECT value FROM appliance_settings WHERE key = $1', [key])
  return rows[0]?.value ?? null
}

async function writeSetting(db: Queryable, key: string, value: unknown, userId: number | null): Promise<void> {
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at, updated_by) VALUES ($1, $2::jsonb, now(), $3)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
    [key, JSON.stringify(value), userId])
}

async function dropSetting(db: Queryable, key: string): Promise<void> {
  await db.query('DELETE FROM appliance_settings WHERE key = $1', [key])
}

// ---------------------------------------------------------------------------
// Réglages : appliance sauvegardée en externe (VM)
// ---------------------------------------------------------------------------

export const BACKUP_SETTINGS_KEY = 'backup.settings'

export async function getBackupSettings(db: Queryable): Promise<BackupSettings> {
  const v = await readSetting<{ external?: unknown }>(db, BACKUP_SETTINGS_KEY)
  return { external: v?.external === true }
}

/** Enregistre les réglages (personne admin seulement), tracé dans l'audit. */
export async function setBackupSettings(db: Queryable, settings: BackupSettings, actor: BackupActor): Promise<BackupSettings> {
  await assertHumanAdmin(db, actor.userId)
  const value: BackupSettings = { external: settings.external === true }
  await writeSetting(db, BACKUP_SETTINGS_KEY, value, actor.userId)
  await writeAudit(db, { actor, action: 'backup.settings', outcome: 'success', targetType: 'backup', targetId: 'settings', details: { ...value } })
  return value
}

export async function getKeyInfo(db: Queryable): Promise<BackupKeyInfo> {
  const confirmedId = await readSetting<string>(db, BACKUP_KEY_SETTING)
  if (typeof confirmedId === 'string') {
    const info = await readSetting<KeySetting>(db, BACKUP_KEY_INFO_SETTING)
    return { state: 'confirmed', fingerprint: info?.fingerprint ?? null, created_at: info?.created_at ?? null }
  }
  const pending = await readSetting<KeySetting>(db, BACKUP_PENDING_KEY_SETTING)
  if (pending?.credential_id) return { state: 'pending', fingerprint: pending.fingerprint, created_at: pending.created_at }
  return { state: 'none', fingerprint: null, created_at: null }
}

/** Nouvelle valeur : 32 octets aléatoires, en base64url (43 caractères). */
export function newBackupKeyValue(): string {
  return randomBytes(32).toString('base64url')
}

/**
 * Crée la clé (en attente de confirmation) et la rend : c'est la seule fois
 * qu'elle sort de la console. Une clé en attente non confirmée est remplacée
 * (aucune sauvegarde ne l'a utilisée) ; une clé confirmée ne l'est jamais.
 */
export async function generateBackupKey(db: Queryable, actor: BackupActor, deps?: BackupDeps): Promise<{ value: string, fingerprint: string }> {
  const admin = await assertHumanAdmin(db, actor.userId)
  if ((await getKeyInfo(db)).state === 'confirmed') throw new BackupError('E_EXISTS', 'key-confirmed')
  const value = newBackupKeyValue()
  const fingerprint = backupKeyFingerprint(value)
  await storePending(db, value, fingerprint, admin.id, deps)
  await writeAudit(db, {
    actor, action: 'backup.key.generate', outcome: 'success', targetType: 'backup-key', details: { fingerprint },
  })
  return { value, fingerprint }
}

async function storePending(db: Queryable, value: string, fingerprint: string, userId: number, deps?: BackupDeps): Promise<string> {
  const old = await readSetting<KeySetting>(db, BACKUP_PENDING_KEY_SETTING)
  const id = await encryptSecret(db, { kind: 'backup-key', value, createdBy: userId })
  // Aucun caractère de la clé en indice (credentials.hint est en clair) : son empreinte publique seulement.
  await db.query(`UPDATE credentials SET hint = $2 WHERE id = $1`, [id, `#${fingerprint.slice(0, 16)}`])
  await writeSetting(db, BACKUP_PENDING_KEY_SETTING,
    { credential_id: id, fingerprint, created_at: (deps?.now ?? new Date()).toISOString() } satisfies KeySetting, userId)
  if (old?.credential_id && old.credential_id !== id) await deleteSecret(db, old.credential_id)
  return id
}

/**
 * Confirme que la clé en attente a été copiée : l'administrateur retape ses
 * clé entière (collée depuis l'endroit où elle a été rangée) : une copie
 * tronquée ou altérée est refusée. La clé devient celle du helper.
 */
export async function confirmBackupKey(db: Queryable, retyped: string, actor: BackupActor, deps?: BackupDeps): Promise<BackupKeyInfo> {
  const admin = await assertHumanAdmin(db, actor.userId)
  const pending = await readSetting<KeySetting>(db, BACKUP_PENDING_KEY_SETTING)
  if (!pending?.credential_id) throw new BackupError('E_PRECONDITION', 'no-pending-key')
  if ((await getKeyInfo(db)).state === 'confirmed') throw new BackupError('E_EXISTS', 'key-confirmed')
  const secret = await decryptSecret(db, pending.credential_id)
  const want = Buffer.from(secret.value)
  const got = Buffer.from(String(retyped ?? '').trim())
  if (got.length !== want.length || !timingSafeEqual(got, want)) {
    await writeAudit(db, { actor, action: 'backup.key.confirm', outcome: 'failure', targetType: 'backup-key', details: { reason: 'mismatch' } })
    throw new BackupError('E_VALIDATION', 'key-mismatch')
  }
  await promote(db, pending, admin.id, deps)
  await writeAudit(db, {
    actor, action: 'backup.key.confirm', outcome: 'success', targetType: 'backup-key', details: { fingerprint: pending.fingerprint },
  })
  return getKeyInfo(db)
}

async function promote(db: Queryable, k: KeySetting, userId: number, deps?: BackupDeps): Promise<void> {
  await writeSetting(db, BACKUP_KEY_INFO_SETTING,
    { ...k, confirmed_at: (deps?.now ?? new Date()).toISOString() } satisfies KeySetting, userId)
  await writeSetting(db, BACKUP_KEY_SETTING, k.credential_id, userId)
  await dropSetting(db, BACKUP_PENDING_KEY_SETTING)
}

/**
 * Reprend la clé d'une autre installation (appliance neuve qui restaure des
 * sauvegardes existantes) : l'administrateur la possède déjà, elle est donc
 * confirmée d'emblée. Refusé si une clé confirmée existe.
 */
export async function importBackupKey(db: Queryable, value: string, actor: BackupActor, deps?: BackupDeps): Promise<BackupKeyInfo> {
  const admin = await assertHumanAdmin(db, actor.userId)
  if ((await getKeyInfo(db)).state === 'confirmed') throw new BackupError('E_EXISTS', 'key-confirmed')
  const trimmed = String(value ?? '').trim()
  const fingerprint = backupKeyFingerprint(trimmed)
  const id = await storePending(db, trimmed, fingerprint, admin.id, deps)
  await promote(db, { credential_id: id, fingerprint, created_at: (deps?.now ?? new Date()).toISOString() }, admin.id, deps)
  await writeAudit(db, { actor, action: 'backup.key.import', outcome: 'success', targetType: 'backup-key', details: { fingerprint } })
  return getKeyInfo(db)
}

// ---------------------------------------------------------------------------
// Destinations
// ---------------------------------------------------------------------------

const credentialInput = z.strictObject({
  username: z.string().trim().min(1).max(128),
  secret: z.string().min(1).max(256),
})

/** Corps de POST /api/backups/destinations. */
export const destinationBodySchema = z.strictObject({
  name: z.string().regex(BACKUP_NAME_RE),
  kind: z.enum(BACKUP_KINDS),
  config: z.record(z.string(), z.string().max(12000)).default({}),
  credential: credentialInput.optional(),
  retention_days: z.number().int().min(1).max(3650).default(30),
  retention_count: z.number().int().min(1).max(1000).default(7),
  enabled: z.boolean().default(true),
})
export type DestinationBody = z.infer<typeof destinationBodySchema>

/** Corps de PUT /api/backups/destinations/:id : le type ne change pas ; credential absent = inchangé. */
export const destinationUpdateSchema = z.strictObject({
  config: z.record(z.string(), z.string().max(12000)).optional(),
  credential: credentialInput.optional(),
  retention_days: z.number().int().min(1).max(3650).optional(),
  retention_count: z.number().int().min(1).max(1000).optional(),
  enabled: z.boolean().optional(),
})
export type DestinationUpdate = z.infer<typeof destinationUpdateSchema>

const CRED_KIND: Partial<Record<BackupKind, SecretKind>> = { smb: 'smb-password', s3: 's3-secret' }

export function checkConfig(kind: BackupKind, raw: Record<string, unknown>): Record<string, string> {
  const parsed = BACKUP_CONFIG_SCHEMAS[kind].safeParse(compactConfig(raw))
  if (!parsed.success) {
    const field = String(parsed.error.issues[0]?.path[0] ?? 'config')
    throw new BackupError('E_VALIDATION', `config-${field}`)
  }
  return parsed.data as Record<string, string>
}

function checkCredential(kind: BackupKind, cred: { username: string, secret: string }): void {
  if (kind === 'smb' && !SMB_USER_RE.test(cred.username)) throw new BackupError('E_VALIDATION', 'smb-user')
  if (kind === 's3' && !S3_ACCESS_KEY_RE.test(cred.username)) throw new BackupError('E_VALIDATION', 's3-access-key')
  if (kind === 's3' && !S3_SECRET_RE.test(cred.secret)) throw new BackupError('E_VALIDATION', 's3-secret')
  if (kind === 'smb' && (/[\r\n\0]/.test(cred.secret) || cred.secret.length > 256)) throw new BackupError('E_VALIDATION', 'smb-password')
}

interface DestRow {
  id: string
  name: string
  kind: BackupKind
  config: Record<string, string>
  credential_id: string | null
  cred_username: string | null
  cred_hint: string | null
  retention_days: number
  retention_count: number
  enabled: boolean
  last_test_at: string | null
  last_error: string | null
  created_at: string
  last_success_at: string | null
  last_restore_test_at: string | null
  req_id: string | null
  req_status: string | null
  req_code: string | null
}

const DEST_SELECT = `SELECT d.id::text, d.name, d.kind, d.config, d.credential_id::text, c.username AS cred_username, c.hint AS cred_hint,
    d.retention_days, d.retention_count, d.enabled, ${ts('d.last_test_at')} AS last_test_at, d.last_error, ${ts('d.created_at')} AS created_at,
    (SELECT ${ts('max(r.finished_at)')} FROM backup_runs r WHERE r.destination_id = d.id AND r.status = 'succeeded') AS last_success_at,
    (SELECT ${ts('max(r.restore_tested_at)')} FROM backup_runs r WHERE r.destination_id = d.id) AS last_restore_test_at,
    q.id::text AS req_id, q.status AS req_status, q.code AS req_code
  FROM backup_destinations d
  LEFT JOIN credentials c ON c.id = d.credential_id
  LEFT JOIN LATERAL (SELECT id, status, code FROM helper_requests
                      WHERE type = 'test-backup-destination' AND params->>'destination_id' = d.id::text
                      ORDER BY created_at DESC, finished_at DESC NULLS FIRST LIMIT 1) q ON true`

function destToApi(r: DestRow): BackupDestination {
  return {
    id: r.id,
    name: r.name,
    kind: r.kind,
    config: r.config ?? {},
    credential: r.credential_id ? { username: r.cred_username, hint: r.cred_hint ?? '…' } : null,
    retention_days: r.retention_days,
    retention_count: r.retention_count,
    enabled: r.enabled,
    last_test_at: r.last_test_at,
    last_error: r.last_error,
    created_at: r.created_at,
    last_success_at: r.last_success_at,
    last_restore_test_at: r.last_restore_test_at,
    request: r.req_id ? { id: r.req_id, status: r.req_status ?? 'pending', code: r.req_code } : null,
  }
}

export async function listDestinations(db: Queryable): Promise<BackupDestination[]> {
  const { rows } = await db.query<DestRow>(`${DEST_SELECT} ORDER BY d.created_at, d.name LIMIT 100`)
  return rows.map(destToApi)
}

export async function getDestination(db: Queryable, id: string): Promise<BackupDestination | null> {
  if (!uuidSchema.safeParse(id).success) return null
  const { rows } = await db.query<DestRow>(`${DEST_SELECT} WHERE d.id = $1`, [id])
  return rows[0] ? destToApi(rows[0]) : null
}

async function mustGetDestination(db: Queryable, id: string): Promise<BackupDestination> {
  const d = await getDestination(db, id)
  if (!d) throw new BackupError('E_NOT_FOUND', 'destination')
  return d
}

async function submitTest(db: Queryable, id: string, actor: AuditActor, deps?: BackupDeps): Promise<string> {
  const req = await submitRequest(db, deps?.requestsDir ?? getConfig().requestsDir, 'test-backup-destination',
    { destination_id: id }, requesterOf(actor, deps), deps?.now ?? new Date())
  return req.id
}

export interface CreatedDestination {
  destination: BackupDestination
  requestId: string
  /** Présente seulement si la clé vient d'être créée avec cette destination (aucune clé confirmée) : affichée une fois. */
  key?: { value: string, fingerprint: string }
}

/**
 * Déclare une destination, puis demande son essai (le helper résout et
 * épingle l'adresse, ouvre le pare-feu vers elle seule, écrit et relit un
 * fichier témoin). Avec la première destination naît la clé de sauvegarde.
 */
export async function createDestination(db: Queryable, body: DestinationBody, actor: BackupActor, deps?: BackupDeps): Promise<CreatedDestination> {
  const admin = await assertHumanAdmin(db, actor.userId)
  if (!BACKUP_NAME_RE.test(body.name)) throw new BackupError('E_VALIDATION', 'name')
  const config = checkConfig(body.kind, body.config ?? {})
  const credKind = CRED_KIND[body.kind]
  if (credKind && !body.credential) throw new BackupError('E_VALIDATION', 'credential-required')
  if (!credKind && body.credential) throw new BackupError('E_VALIDATION', 'credential-unexpected')
  if (credKind && body.credential) checkCredential(body.kind, body.credential)
  const exists = await db.query('SELECT 1 FROM backup_destinations WHERE name = $1', [body.name])
  if (exists.rowCount) throw new BackupError('E_EXISTS', 'name')

  // Tant qu'aucune clé n'est confirmée, chaque création en rend une nouvelle (la précédente, jamais
  // confirmée, n'a servi à rien) : la personne voit toujours la clé qui sera utilisée.
  let key: CreatedDestination['key']
  if ((await getKeyInfo(db)).state !== 'confirmed') key = await generateBackupKey(db, actor, deps)

  const credentialId = credKind && body.credential
    ? await encryptSecret(db, { kind: credKind, value: body.credential.secret, username: body.credential.username, createdBy: admin.id })
    : null
  let id: string
  try {
    const { rows } = await db.query<{ id: string }>(
      `INSERT INTO backup_destinations (name, kind, config, credential_id, retention_days, retention_count, enabled, created_by)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8) RETURNING id::text`,
      [body.name, body.kind, JSON.stringify(config), credentialId, body.retention_days, body.retention_count, body.enabled, admin.id])
    id = rows[0]!.id
  }
  catch (err) {
    if (credentialId) await deleteSecret(db, credentialId)
    if ((err as { code?: string }).code === '23505') throw new BackupError('E_EXISTS', 'name')
    throw err
  }
  const requestId = await submitTest(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: 'backup.destination.create', outcome: 'success', targetType: 'backup-destination', targetId: id, requestId,
    details: {
      name: body.name, kind: body.kind, config: auditConfig(config), retention_days: body.retention_days,
      retention_count: body.retention_count, enabled: body.enabled, username: body.credential?.username ?? null,
    },
  })
  return { destination: (await getDestination(db, id))!, requestId, ...(key ? { key } : {}) }
}

/** Configuration pour l'audit : l'AC complète n'y est pas recopiée. */
function auditConfig(config: Record<string, string>): Record<string, string> {
  const out = { ...config }
  if (out.ca_pem) out.ca_pem = `[${out.ca_pem.length} B]`
  return out
}

export async function updateDestination(db: Queryable, id: string, body: DestinationUpdate, actor: BackupActor, deps?: BackupDeps): Promise<{ destination: BackupDestination, requestId: string | null }> {
  const admin = await assertHumanAdmin(db, actor.userId)
  const d = await mustGetDestination(db, id)
  const config = body.config ? checkConfig(d.kind, body.config) : null
  const credKind = CRED_KIND[d.kind]
  if (body.credential && !credKind) throw new BackupError('E_VALIDATION', 'credential-unexpected')
  if (body.credential) checkCredential(d.kind, body.credential)
  const sets: string[] = []
  const params: unknown[] = [id]
  const set = (col: string, v: unknown, cast = '') => {
    params.push(v)
    sets.push(`${col} = $${params.length}${cast}`)
  }
  if (config) set('config', JSON.stringify(config), '::jsonb')
  if (body.retention_days !== undefined) set('retention_days', body.retention_days)
  if (body.retention_count !== undefined) set('retention_count', body.retention_count)
  if (body.enabled !== undefined) set('enabled', body.enabled)
  if (body.credential && credKind) {
    const row = await db.query<{ credential_id: string | null }>('SELECT credential_id::text FROM backup_destinations WHERE id = $1', [id])
    const cid = row.rows[0]?.credential_id
    if (cid) await rotateSecret(db, cid, body.credential.secret, body.credential.username)
    else set('credential_id', await encryptSecret(db, { kind: credKind, value: body.credential.secret, username: body.credential.username, createdBy: admin.id }))
  }
  if (sets.length) await db.query(`UPDATE backup_destinations SET ${sets.join(', ')} WHERE id = $1`, params)
  // Une adresse ou un accès changé exige un nouvel essai avant toute sauvegarde (empreinte de configuration côté helper).
  const changed = !!config || !!body.credential || body.enabled === true
  const requestId = changed ? await submitTest(db, id, actor, deps) : null
  await writeAudit(db, {
    actor, action: 'backup.destination.update', outcome: 'success', targetType: 'backup-destination', targetId: id, requestId,
    details: {
      name: d.name, ...(config ? { config: auditConfig(config) } : {}), retention_days: body.retention_days, retention_count: body.retention_count,
      enabled: body.enabled, credential_changed: !!body.credential, username: body.credential?.username,
    },
  })
  return { destination: (await getDestination(db, id))!, requestId }
}

/**
 * Retire une destination et son historique (les archives restent sur la
 * destination) ; le helper retire son épinglage et sa règle de pare-feu.
 */
export async function deleteDestination(db: Queryable, id: string, actor: BackupActor, deps?: BackupDeps): Promise<{ requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const d = await mustGetDestination(db, id)
  if (d.request && ['pending', 'running'].includes(d.request.status)) throw new BackupError('E_PRECONDITION', 'busy')
  const running = await db.query(`SELECT 1 FROM backup_runs WHERE destination_id = $1 AND status IN ('pending', 'running')`, [id])
  if (running.rowCount) throw new BackupError('E_PRECONDITION', 'busy')
  const row = await db.query<{ credential_id: string | null }>('DELETE FROM backup_destinations WHERE id = $1 RETURNING credential_id::text', [id])
  const cid = row.rows[0]?.credential_id
  if (cid) await deleteSecret(db, cid)
  const requestId = await submitTest(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: 'backup.destination.delete', outcome: 'success', targetType: 'backup-destination', targetId: id, requestId,
    details: { name: d.name, kind: d.kind },
  })
  return { requestId }
}

export async function testDestination(db: Queryable, id: string, actor: BackupActor, deps?: BackupDeps): Promise<{ destination: BackupDestination, requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const d = await mustGetDestination(db, id)
  if (d.request && ['pending', 'running'].includes(d.request.status)) throw new BackupError('E_PRECONDITION', 'busy')
  const requestId = await submitTest(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: 'backup.destination.test', outcome: 'success', targetType: 'backup-destination', targetId: id, requestId,
    details: { name: d.name },
  })
  return { destination: (await getDestination(db, id))!, requestId }
}

// ---------------------------------------------------------------------------
// Exécutions
// ---------------------------------------------------------------------------

interface RunRow {
  id: string
  destination_id: string
  destination_name: string
  trigger: BackupRun['trigger']
  status: BackupRun['status']
  started_at: string | null
  finished_at: string | null
  size_bytes: string | null
  sha256: string | null
  error: string | null
  restore_tested_at: string | null
  created_by: string | null
  created_at: string
  contents: BackupRun['contents']
  req_id: string | null
  req_status: string | null
  req_code: string | null
  req_mode: 'verify' | 'restore' | null
}

const RUN_SELECT = `SELECT r.id::text, r.destination_id::text, d.name AS destination_name, r.trigger, r.status,
    ${ts('r.started_at')} AS started_at, ${ts('r.finished_at')} AS finished_at, r.size_bytes::text, r.sha256, r.error,
    ${ts('r.restore_tested_at')} AS restore_tested_at, u.username AS created_by, ${ts('r.created_at')} AS created_at, r.contents,
    q.id::text AS req_id, q.status AS req_status, q.code AS req_code, q.params->>'mode' AS req_mode
  FROM backup_runs r
  JOIN backup_destinations d ON d.id = r.destination_id
  LEFT JOIN users u ON u.id = r.created_by
  LEFT JOIN LATERAL (SELECT id, status, code, params FROM helper_requests
                      WHERE type = 'restore-backup' AND params->>'run_id' = r.id::text
                      ORDER BY created_at DESC, finished_at DESC NULLS FIRST LIMIT 1) q ON true`

/** Inventaire montré : seulement les champs connus et sans secret (le helper n'en écrit pas d'autre). */
function safeContents(c: BackupRun['contents']): BackupRun['contents'] {
  if (!c || typeof c !== 'object') return null
  const modules = Array.isArray(c.modules)
    ? c.modules.filter(m => m && typeof m.id === 'string').slice(0, 200).map(m => ({ id: m.id, ...(typeof m.version === 'string' ? { version: m.version } : {}) }))
    : undefined
  const pick: Record<string, unknown> = {}
  for (const k of ['appliance_version', 'schema_version', 'fqdn', 'key_fingerprint', 'files', 'plain_bytes', 'imported', 'same_key'] as const) {
    if (c[k] !== undefined) pick[k] = c[k]
  }
  return { ...pick, ...(modules ? { modules } : {}) }
}

function runToApi(r: RunRow): BackupRun {
  return {
    id: r.id,
    destination_id: r.destination_id,
    destination_name: r.destination_name,
    trigger: r.trigger,
    status: r.status,
    started_at: r.started_at,
    finished_at: r.finished_at,
    size_bytes: r.size_bytes === null ? null : Number(r.size_bytes),
    sha256: r.sha256,
    error: r.error,
    restore_tested_at: r.restore_tested_at,
    created_by: r.created_by,
    created_at: r.created_at,
    contents: safeContents(r.contents),
    request: r.req_id ? { id: r.req_id, status: r.req_status ?? 'pending', code: r.req_code, mode: r.req_mode === 'restore' ? 'restore' : 'verify' } : null,
  }
}

export async function listRuns(db: Queryable, limit = 100): Promise<BackupRun[]> {
  const { rows } = await db.query<RunRow>(`${RUN_SELECT} ORDER BY r.created_at DESC, r.id LIMIT $1`, [Math.max(1, Math.min(500, limit))])
  return rows.map(runToApi)
}

export async function getRun(db: Queryable, id: string): Promise<BackupRun | null> {
  if (!uuidSchema.safeParse(id).success) return null
  const { rows } = await db.query<RunRow>(`${RUN_SELECT} WHERE r.id = $1`, [id])
  return rows[0] ? runToApi(rows[0]) : null
}

/**
 * Sauvegarde à la demande : une ligne « pending » par destination (toutes les
 * destinations actives si aucune n'est désignée), puis run-backup pour chacune.
 */
export async function startBackup(db: Queryable, destinationId: string | null, actor: BackupActor, deps?: BackupDeps): Promise<{ runs: { run_id: string, request_id: string }[] }> {
  const admin = await assertHumanAdmin(db, actor.userId)
  if ((await getKeyInfo(db)).state !== 'confirmed') throw new BackupError('E_PRECONDITION', 'key')
  let dests: BackupDestination[]
  if (destinationId) dests = [await mustGetDestination(db, destinationId)]
  else dests = (await listDestinations(db)).filter(d => d.enabled)
  if (!dests.length) throw new BackupError('E_PRECONDITION', 'no-destination')
  for (const d of dests) {
    if (!d.enabled) throw new BackupError('E_PRECONDITION', 'disabled')
    if (d.kind !== 'local' && (!d.last_test_at || d.last_error)) throw new BackupError('E_PRECONDITION', 'untested')
  }
  const busy = await db.query(`SELECT 1 FROM backup_runs WHERE status IN ('pending', 'running') AND destination_id = ANY($1::uuid[])`, [dests.map(d => d.id)])
  if (busy.rowCount) throw new BackupError('E_PRECONDITION', 'busy')
  const out: { run_id: string, request_id: string }[] = []
  for (const d of dests) {
    const { rows } = await db.query<{ id: string }>(
      `INSERT INTO backup_runs (destination_id, trigger, created_by) VALUES ($1, 'manual', $2) RETURNING id::text`, [d.id, admin.id])
    const runId = rows[0]!.id
    let requestId: string
    try {
      requestId = (await submitRequest(db, deps?.requestsDir ?? getConfig().requestsDir, 'run-backup', { run_id: runId },
        requesterOf(actor, deps), deps?.now ?? new Date())).id
    }
    catch (err) {
      await db.query(`UPDATE backup_runs SET status = 'failed', error = 'request not written', finished_at = now() WHERE id = $1`, [runId])
      throw err
    }
    out.push({ run_id: runId, request_id: requestId })
    await writeAudit(db, {
      actor, action: 'backup.run.start', outcome: 'success', targetType: 'backup-run', targetId: runId, requestId,
      details: { destination: d.name },
    })
  }
  return { runs: out }
}

/**
 * Vérification (déchiffrement, empreintes du manifeste, restauration de la
 * base dans une base jetable) ou restauration complète. La restauration
 * passe toujours d'abord par la vérification, côté helper ; elle exige la
 * confirmation explicite de la modale (confirm: true).
 */
export async function requestRestore(db: Queryable, runId: string, mode: 'verify' | 'restore', confirm: boolean, actor: BackupActor, deps?: BackupDeps): Promise<{ run: BackupRun, requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const run = await getRun(db, runId)
  if (!run) throw new BackupError('E_NOT_FOUND', 'run')
  if (run.status !== 'succeeded') throw new BackupError('E_PRECONDITION', 'not-succeeded')
  if (mode === 'restore' && confirm !== true) throw new BackupError('E_PRECONDITION', 'not-confirmed')
  if (run.request && ['pending', 'running'].includes(run.request.status)) throw new BackupError('E_PRECONDITION', 'busy')
  const params = mode === 'restore' ? { run_id: runId, mode, confirm: true as const } : { run_id: runId, mode }
  const req = await submitRequest(db, deps?.requestsDir ?? getConfig().requestsDir, 'restore-backup', params, requesterOf(actor, deps), deps?.now ?? new Date())
  await writeAudit(db, {
    actor, action: mode === 'restore' ? 'backup.run.restore' : 'backup.run.verify', outcome: 'success',
    targetType: 'backup-run', targetId: runId, requestId: req.id,
    details: { destination: run.destination_name, created_at: run.created_at, sha256: run.sha256 },
  })
  return { run: (await getRun(db, runId))!, requestId: req.id }
}

// ---------------------------------------------------------------------------
// Santé
// ---------------------------------------------------------------------------

/**
 * Signal de santé : dernière sauvegarde d'une destination en échec, clé non
 * confirmée, aucune destination (sauf appliance sauvegardée en externe), dernière réussite trop ancienne, aucun essai
 * de restauration depuis RESTORE_TEST_DAYS jours.
 */
export async function backupHealth(db: Queryable, now: Date = new Date()): Promise<BackupHealth> {
  const { rows } = await db.query<{ name: string, last_status: string | null, last_success_at: string | null, last_test: string | null }>(
    `SELECT d.name,
            (SELECT r.status FROM backup_runs r WHERE r.destination_id = d.id AND r.status IN ('succeeded', 'failed')
              ORDER BY coalesce(r.finished_at, r.created_at) DESC LIMIT 1) AS last_status,
            (SELECT ${ts('max(r.finished_at)')} FROM backup_runs r WHERE r.destination_id = d.id AND r.status = 'succeeded') AS last_success_at,
            (SELECT ${ts('max(r.restore_tested_at)')} FROM backup_runs r WHERE r.destination_id = d.id) AS last_test
       FROM backup_destinations d WHERE d.enabled ORDER BY d.name`)
  const key = await getKeyInfo(db)
  const { external } = await getBackupSettings(db)
  const failed = rows.filter(r => r.last_status === 'failed').map(r => r.name)
  const max = (xs: (string | null)[]) => xs.filter((x): x is string => !!x).sort((a, b) => a.localeCompare(b)).at(-1) ?? null
  const lastSuccess = max(rows.map(r => r.last_success_at))
  const lastTest = max(rows.map(r => r.last_test))
  let state: BackupHealth['state'] = 'ok'
  if (failed.length) state = 'failed'
  else if (key.state !== 'confirmed' && rows.length) state = 'key'
  // Sauvegardée en externe (VM) et aucune destination : rien à signaler.
  else if (!rows.length) state = external ? 'external' : 'none'
  else if (!lastSuccess || now.getTime() - Date.parse(lastSuccess) > BACKUP_STALE_HOURS * 3600_000) state = 'stale'
  else if (!lastTest || now.getTime() - Date.parse(lastTest) > RESTORE_TEST_DAYS * 86_400_000) state = 'untested'
  return { state, last_success_at: lastSuccess, last_restore_test_at: lastTest, failed }
}

export async function backupOverview(db: Queryable, now: Date = new Date()): Promise<BackupOverview> {
  return {
    key: await getKeyInfo(db),
    settings: await getBackupSettings(db),
    destinations: await listDestinations(db),
    runs: await listRuns(db),
    health: await backupHealth(db, now),
    schedule: { time: BACKUP_SCHEDULE_TIME, restore_test_days: RESTORE_TEST_DAYS },
  }
}
