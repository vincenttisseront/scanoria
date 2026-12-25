// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cibles DAST autorisées (0.10, chantier A, CLAUDE.md § 6.5, contrat 49).
// Rien n'est scanné hors de ces lignes. Règles fixes :
//   - seule une personne (users.kind « human ») de rôle admin déclare,
//     suspend, reprend ou retire une cible ; propriétaire et attestation
//     d'autorisation sont obligatoires ; une identité non humaine, un jeton
//     d'API ou l'IA ne déclarent ni n'activent jamais rien ;
//   - une cible naît en mode passif ; le mode actif demande une confirmation
//     explicite (confirmActiveMode), tracée dans l'audit ;
//   - l'authentification de la cible (en-tête ou cookie) est chiffrée
//     (credentials « target-auth ») et ne sort jamais : ni API, ni audit, ni
//     journal ; seuls le nom de l'en-tête et un indice s'affichent ;
//   - chaque changement dépose resolve-dast-target : le helper root résout le
//     nom, refuse les adresses interdites, épingle les adresses et écrit (ou
//     retire) l'enregistrement que relit le runner.

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { getConfig } from '../utils/config'
import { writeAudit, type AuditActor } from '../utils/audit'
import { deleteSecret, encryptSecret, rotateSecret } from '../utils/secrets'
import { dropAccounts } from '../online/account'
import { submitRequest, type Requester } from '../utils/requests'
import { hasRole, uuidSchema, type Role } from '#shared/schemas'
import {
  DAST_CREATED_VIA, DAST_FORBIDDEN_HEADERS, DAST_HEADER_NAME_RE, DAST_HEADER_VALUE_RE, DAST_NAME_RE, DAST_TARGET_KINDS,
  parseDastUrl, type DastCreatedVia, type DastMode, type DastTarget, type DastTargetKind, type DastTargetState,
} from '#shared/dast'

export type DastErrorCode = 'E_NOT_FOUND' | 'E_EXISTS' | 'E_VALIDATION' | 'E_FORBIDDEN' | 'E_PRECONDITION'

export class DastError extends Error {
  constructor(public readonly code: DastErrorCode, public readonly reason?: string) {
    super(reason ? `${code}: ${reason}` : code)
    this.name = 'DastError'
  }
}

/** Durée maximale d'une cible éphémère (J14) : une recette ne vit pas plus de 30 jours. */
export const EPHEMERAL_MAX_DAYS = 30

export const targetAuthSchema = z.strictObject({
  header: z.string().regex(DAST_HEADER_NAME_RE)
    .refine(h => !(DAST_FORBIDDEN_HEADERS as readonly string[]).includes(h.toLowerCase()), { message: 'forbidden-header' }),
  value: z.string().regex(DAST_HEADER_VALUE_RE).refine(v => v.trim().length > 0),
})
export type TargetAuthInput = z.infer<typeof targetAuthSchema>

const dastUrl = z.string().max(512).refine(u => parseDastUrl(u) !== null, { message: 'invalid-url' })

/** Corps de POST /api/dast/targets (noms de l'API, en snake_case). */
export const targetBodySchema = z.strictObject({
  name: z.string().regex(DAST_NAME_RE),
  url: dastUrl,
  owner: z.string().trim().min(1).max(200),
  attestation: z.string().trim().min(10).max(2000),
  kind: z.enum(DAST_TARGET_KINDS).default('permanent'),
  expires_at: z.iso.datetime({ offset: true }).optional(),
  project_id: uuidSchema.optional(),
  llm_app: z.boolean().default(false),
  auth: targetAuthSchema.optional(),
  created_via: z.enum(['manual', 'surface']).default('manual'),
})
export type TargetBody = z.infer<typeof targetBodySchema>

/** Entrée de createDastTarget (contrat convenu avec les chantiers D et E). */
export interface CreateDastTargetInput {
  name: string
  url: string
  owner: string
  attestation: string
  kind?: DastTargetKind
  expiresAt?: string | Date | null
  projectId?: string | null
  deploymentId?: string | null
  llmApp?: boolean
  auth?: TargetAuthInput | null
  createdVia?: DastCreatedVia
  /** Administrateur humain qui atteste l'autorisation (users.id). */
  attestedBy: number
  /**
   * 1.1.40 : cible de recette (éphémère) née en mode actif, confirmé par
   * l'attestant dans la politique de recette. Refusé pour toute autre cible :
   * une cible déclarée à la main passe en actif par sa propre modale.
   */
  active?: boolean
}

export interface DastDeps {
  requestsDir?: string
  requester?: Requester
  now?: Date
}

export function bodyToInput(body: TargetBody, attestedBy: number): CreateDastTargetInput {
  return {
    name: body.name,
    url: body.url,
    owner: body.owner,
    attestation: body.attestation,
    kind: body.kind,
    expiresAt: body.expires_at ?? null,
    projectId: body.project_id ?? null,
    llmApp: body.llm_app,
    auth: body.auth ?? null,
    createdVia: body.created_via,
    attestedBy,
  }
}

const ts = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

interface Row {
  id: string
  name: string
  url: string
  owner: string
  attestation: string
  attested_by: string | null
  attested_at: string
  kind: DastTargetKind
  expires_at: string | null
  expired: boolean
  project_id: string | null
  project_name: string | null
  deployment_id: string | null
  mode: DastMode
  active_confirmed_by: string | null
  active_confirmed_at: string | null
  addresses: string[]
  auth_credential_id: string | null
  auth_header: string | null
  auth_hint: string | null
  llm_app: boolean
  state: DastTargetState
  created_via: DastCreatedVia
  created_at: string
  req_id: string | null
  req_status: string | null
  req_code: string | null
}

const SELECT = `SELECT t.id::text, t.name, t.url, t.owner, t.attestation, ua.username AS attested_by, ${ts('t.attested_at')} AS attested_at,
    t.kind, ${ts('t.expires_at')} AS expires_at, (t.expires_at IS NOT NULL AND t.expires_at <= now()) AS expired,
    t.project_id::text, p.name AS project_name, t.deployment_id::text, t.mode,
    uc.username AS active_confirmed_by, ${ts('t.active_confirmed_at')} AS active_confirmed_at,
    ARRAY(SELECT host(a) FROM unnest(t.addresses) AS a ORDER BY 1) AS addresses,
    t.auth_credential_id::text, c.username AS auth_header, c.hint AS auth_hint,
    t.llm_app, t.state, t.created_via, ${ts('t.created_at')} AS created_at,
    q.id::text AS req_id, q.status AS req_status, q.code AS req_code
  FROM dast_targets t
  LEFT JOIN users ua ON ua.id = t.attested_by
  LEFT JOIN users uc ON uc.id = t.active_confirmed_by
  LEFT JOIN projects p ON p.id = t.project_id
  LEFT JOIN credentials c ON c.id = t.auth_credential_id
  LEFT JOIN LATERAL (SELECT id, status, code FROM helper_requests
                      WHERE type = 'resolve-dast-target' AND params->>'target_id' = t.id::text
                      -- Horodatage à la seconde : à égalité, la demande encore en cours, puis la
                      -- dernière terminée (le helper les traite dans l'ordre).
                      ORDER BY created_at DESC, finished_at DESC NULLS FIRST LIMIT 1) q ON true`

function toApi(r: Row): DastTarget {
  return {
    id: r.id,
    name: r.name,
    url: r.url,
    owner: r.owner,
    attestation: r.attestation,
    attested_by: r.attested_by,
    attested_at: r.attested_at,
    kind: r.kind,
    expires_at: r.expires_at,
    project_id: r.project_id,
    project_name: r.project_name,
    deployment_id: r.deployment_id,
    mode: r.mode,
    active_confirmed_by: r.active_confirmed_by,
    active_confirmed_at: r.active_confirmed_at,
    addresses: r.addresses ?? [],
    auth: r.auth_credential_id && r.auth_header ? { header: r.auth_header, hint: r.auth_hint ?? '…' } : null,
    llm_app: r.llm_app,
    // Une cible active dont l'échéance est passée est expirée, même avant la mise à jour de la ligne.
    state: r.state === 'active' && r.expired ? 'expired' : r.state,
    created_via: r.created_via,
    created_at: r.created_at,
    request: r.req_id ? { id: r.req_id, status: r.req_status ?? 'pending', code: r.req_code } : null,
  }
}

export interface ListFilter {
  projectId?: string
  includeRemoved?: boolean
}

export async function listDastTargets(db: Queryable, f: ListFilter = {}): Promise<DastTarget[]> {
  const where: string[] = []
  const params: unknown[] = []
  if (!f.includeRemoved) where.push(`t.state <> 'removed'`)
  if (f.projectId) {
    params.push(f.projectId)
    where.push(`(t.project_id = $${params.length} OR t.project_id IS NULL)`)
  }
  const { rows } = await db.query<Row>(`${SELECT} ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY t.name LIMIT 500`, params)
  return rows.map(toApi)
}

export async function getDastTarget(db: Queryable, id: string): Promise<DastTarget | null> {
  if (!uuidSchema.safeParse(id).success) return null
  const { rows } = await db.query<Row>(`${SELECT} WHERE t.id = $1`, [id])
  return rows[0] ? toApi(rows[0]) : null
}

/** Seule une personne (jamais un compte agent ou bot) du rôle voulu agit sur une cible. */
export async function assertHumanRole(db: Queryable, userId: number | null | undefined, role: Role): Promise<{ id: number, username: string }> {
  if (!userId) throw new DastError('E_FORBIDDEN', 'not-human')
  const { rows } = await db.query<{ username: string, role: Role, kind: string, active: boolean }>(
    `SELECT username, role, kind, is_active AS active FROM users WHERE id = $1`, [userId])
  const u = rows[0]
  if (!u?.active || u.kind !== 'human') throw new DastError('E_FORBIDDEN', 'not-human')
  if (!hasRole(u.role, role)) throw new DastError('E_FORBIDDEN', `not-${role}`)
  return { id: userId, username: u.username }
}

export function assertHumanAdmin(db: Queryable, userId: number | null | undefined): Promise<{ id: number, username: string }> {
  return assertHumanRole(db, userId, 'admin')
}

function requesterOf(actor: AuditActor, deps?: DastDeps): Requester {
  if (deps?.requester) return deps.requester
  return { userId: actor.userId ?? 0, username: actor.username ?? 'system', ...(actor.ip ? { address: actor.ip } : {}) }
}

async function submitResolve(db: Queryable, id: string, actor: AuditActor, deps?: DastDeps, acceptChange = false): Promise<string> {
  const req = await submitRequest(db, deps?.requestsDir ?? getConfig().requestsDir, 'resolve-dast-target',
    acceptChange ? { target_id: id, accept_change: true } : { target_id: id }, requesterOf(actor, deps), deps?.now ?? new Date())
  return req.id
}

function checkExpiry(kind: DastTargetKind, expiresAt: Date | null, now: Date): void {
  if (kind === 'ephemeral') {
    if (!expiresAt) throw new DastError('E_VALIDATION', 'expiry-required')
    if (expiresAt.getTime() <= now.getTime()) throw new DastError('E_VALIDATION', 'expiry-past')
    if (expiresAt.getTime() > now.getTime() + EPHEMERAL_MAX_DAYS * 86_400_000) throw new DastError('E_VALIDATION', 'expiry-too-far')
  }
  else if (expiresAt) {
    throw new DastError('E_VALIDATION', 'expiry-permanent')
  }
}

function toDate(v: string | Date | null | undefined): Date | null {
  if (v == null) return null
  const d = v instanceof Date ? v : new Date(v)
  if (Number.isNaN(d.getTime())) throw new DastError('E_VALIDATION', 'expiry-invalid')
  return d
}

async function storeAuth(db: Queryable, auth: TargetAuthInput, createdBy: number): Promise<string> {
  const parsed = targetAuthSchema.safeParse(auth)
  if (!parsed.success) throw new DastError('E_VALIDATION', 'auth')
  // Valeur stockée : la ligne d'en-tête complète, telle que le runner la passe au conteneur.
  return encryptSecret(db, { kind: 'target-auth', value: `${parsed.data.header}: ${parsed.data.value}`, username: parsed.data.header, createdBy })
}

/**
 * Déclare une cible (en mode passif, sauf cible de recette d’une politique en DAST actif). Les droits de la route sont
 * vérifiés par l'appelant ; l'attestant doit en plus être une personne admin.
 */
export async function createDastTarget(db: Queryable, input: CreateDastTargetInput, actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  const now = deps?.now ?? new Date()
  const attestant = await assertHumanAdmin(db, input.attestedBy)
  if (!DAST_NAME_RE.test(input.name)) throw new DastError('E_VALIDATION', 'name')
  if (!parseDastUrl(input.url)) throw new DastError('E_VALIDATION', 'url')
  const owner = input.owner.trim()
  const attestation = input.attestation.trim()
  if (owner.length < 1 || owner.length > 200) throw new DastError('E_VALIDATION', 'owner')
  if (attestation.length < 10 || attestation.length > 2000) throw new DastError('E_VALIDATION', 'attestation')
  const kind = input.kind ?? 'permanent'
  const expiresAt = toDate(input.expiresAt)
  checkExpiry(kind, expiresAt, now)
  const createdVia = input.createdVia ?? 'manual'
  if (!(DAST_CREATED_VIA as readonly string[]).includes(createdVia)) throw new DastError('E_VALIDATION', 'created-via')
  const active = input.active === true
  if (active && (kind !== 'ephemeral' || createdVia !== 'recette')) throw new DastError('E_VALIDATION', 'active-recette-only')
  if (input.projectId) {
    const p = await db.query('SELECT 1 FROM projects WHERE id = $1', [input.projectId])
    if (!p.rowCount) throw new DastError('E_NOT_FOUND', 'project')
  }
  const exists = await db.query(`SELECT 1 FROM dast_targets WHERE name = $1 AND state <> 'removed'`, [input.name])
  if (exists.rowCount) throw new DastError('E_EXISTS')

  const credentialId = input.auth ? await storeAuth(db, input.auth, attestant.id) : null
  let id: string
  try {
    const { rows } = await db.query<{ id: string }>(
      `INSERT INTO dast_targets (name, url, owner, attestation, attested_by, kind, expires_at, project_id, deployment_id,
                                 auth_credential_id, llm_app, created_via, mode, active_confirmed_by, active_confirmed_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, CASE WHEN $14::bigint IS NULL THEN NULL ELSE now() END)
       RETURNING id::text`,
      [input.name, input.url, owner, attestation, attestant.id, kind, expiresAt, input.projectId ?? null, input.deploymentId ?? null,
        credentialId, input.llmApp === true, createdVia, active ? 'active' : 'passive', active ? attestant.id : null])
    id = rows[0]!.id
  }
  catch (err) {
    if (credentialId) await deleteSecret(db, credentialId)
    if ((err as { code?: string }).code === '23505') throw new DastError('E_EXISTS')
    throw err
  }
  const requestId = await submitResolve(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: 'dast.target.create', outcome: 'success', targetType: 'dast-target', targetId: id, requestId,
    details: {
      name: input.name, url: input.url, owner, kind, expires_at: expiresAt?.toISOString() ?? null, project_id: input.projectId ?? null,
      llm_app: input.llmApp === true, created_via: createdVia, attested_by: attestant.username, mode: active ? 'active' : 'passive',
      // Jamais la valeur : seulement le nom de l'en-tête.
      auth_header: input.auth?.header ?? null,
    },
  })
  return { target: (await getDastTarget(db, id))!, requestId }
}

async function mustGet(db: Queryable, id: string): Promise<DastTarget> {
  const t = await getDastTarget(db, id)
  if (!t || t.state === 'removed') throw new DastError('E_NOT_FOUND')
  return t
}

/** Suspend (rien n'est plus scanné) ou reprend une cible ; le helper retire ou réécrit l'enregistrement. */
export async function setDastTargetState(db: Queryable, id: string, state: 'active' | 'suspended', actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const t = await mustGet(db, id)
  if (state === 'active' && t.state === 'expired') throw new DastError('E_PRECONDITION', 'target-expired')
  await db.query('UPDATE dast_targets SET state = $2 WHERE id = $1', [id, state])
  const requestId = await submitResolve(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: state === 'active' ? 'dast.target.resume' : 'dast.target.suspend', outcome: 'success',
    targetType: 'dast-target', targetId: id, requestId, details: { name: t.name },
  })
  return { target: (await getDastTarget(db, id))!, requestId }
}

/** Retire une cible : l'authentification est effacée, l'enregistrement root retiré. */
export async function removeDastTarget(db: Queryable, id: string, actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const t = await mustGet(db, id)
  const { rows } = await db.query<{ cred: string | null }>('SELECT auth_credential_id::text AS cred FROM dast_targets WHERE id = $1', [id])
  await db.query(
    `UPDATE dast_targets SET state = 'removed', mode = 'passive', active_confirmed_by = NULL, active_confirmed_at = NULL,
            auth_credential_id = NULL
       WHERE id = $1`, [id])
  if (rows[0]?.cred) await deleteSecret(db, rows[0].cred)
  await dropAccounts(db, id)
  const requestId = await submitResolve(db, id, actor, deps)
  await writeAudit(db, { actor, action: 'dast.target.remove', outcome: 'success', targetType: 'dast-target', targetId: id, requestId, details: { name: t.name } })
  return { target: (await getDastTarget(db, id))!, requestId }
}

export const activeConfirmSchema = z.strictObject({
  /** Case cochée dans la modale : l'administrateur a lu ce qui sera envoyé et les risques. */
  confirm: z.literal(true),
  /** URL affichée dans la modale : refusée si la cible a changé entre-temps. */
  url: z.string().max(512),
})

/**
 * Passe la cible en mode actif après confirmation explicite d'une personne
 * admin (modale de la console) ; tracé avec l'URL et les adresses épinglées.
 */
export async function confirmActiveMode(db: Queryable, id: string, confirmation: z.infer<typeof activeConfirmSchema>, actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  const admin = await assertHumanAdmin(db, actor.userId)
  const t = await mustGet(db, id)
  if (!activeConfirmSchema.safeParse(confirmation).success) throw new DastError('E_VALIDATION', 'confirmation')
  if (t.state !== 'active') throw new DastError('E_PRECONDITION', `target-${t.state}`)
  if (confirmation.url !== t.url) throw new DastError('E_PRECONDITION', 'target-changed')
  if (t.addresses.length === 0) throw new DastError('E_PRECONDITION', 'target-unresolved')
  await db.query(
    `UPDATE dast_targets SET mode = 'active', active_confirmed_by = $2, active_confirmed_at = now() WHERE id = $1`, [id, admin.id])
  const requestId = await submitResolve(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: 'dast.target.active.confirm', outcome: 'success', targetType: 'dast-target', targetId: id, requestId,
    details: { name: t.name, url: t.url, addresses: t.addresses, confirmed: true },
  })
  return { target: (await getDastTarget(db, id))!, requestId }
}

/** Durée de vie d'une recette déclarée à la main depuis la page Cibles DAST : bornes et défaut (minutes). */
export const MANUAL_RECETTE_TTL_MIN = 15
export const MANUAL_RECETTE_TTL_MAX = 1440
export const MANUAL_RECETTE_TTL_DEFAULT = 240

export const manualRecetteSchema = z.strictObject({
  /** URL de la cible retapée par l'administrateur dans la modale : refusée si elle diffère. */
  url: z.string().max(512),
  /** Case dédiée : l'environnement n'est pas une production et sera détruit après le test. */
  not_production: z.literal(true),
  /** Lu et accepté : le mode actif envoie de vraies charges d'attaque. */
  confirm: z.literal(true),
  ttl_minutes: z.number().int().min(MANUAL_RECETTE_TTL_MIN).max(MANUAL_RECETTE_TTL_MAX).default(MANUAL_RECETTE_TTL_DEFAULT),
})

/**
 * 1.1.41 : une cible éphémère déclarée à la main devient une recette, sans
 * passer par la chaîne de déploiement (J14). Réservé à une personne admin,
 * sur une cible éphémère active et résolue ; l'URL est retapée, l'absence de
 * production attestée par une case dédiée, et la durée de vie ramenée à
 * 24 h au plus à partir de maintenant (jamais prolongée au-delà). La cible
 * passe en mode actif confirmé par cet administrateur : les modules qui
 * n'agissent qu'en actif contre une recette (K11, K14) l'acceptent. Une cible
 * permanente ne le peut jamais.
 */
export async function declareManualRecette(db: Queryable, id: string, input: z.input<typeof manualRecetteSchema>, actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  const admin = await assertHumanAdmin(db, actor.userId)
  const parsed = manualRecetteSchema.safeParse(input)
  if (!parsed.success) throw new DastError('E_VALIDATION', 'confirmation')
  const t = await mustGet(db, id)
  if (t.kind !== 'ephemeral') throw new DastError('E_PRECONDITION', 'recette-permanent')
  // Une recette de la chaîne de déploiement garde le mode décidé par sa politique (J14).
  if (t.deployment_id) throw new DastError('E_PRECONDITION', 'recette-deployment')
  if (t.state !== 'active') throw new DastError('E_PRECONDITION', `target-${t.state}`)
  if (parsed.data.url.trim() !== t.url) throw new DastError('E_PRECONDITION', 'recette-url-mismatch')
  if (t.addresses.length === 0) throw new DastError('E_PRECONDITION', 'target-unresolved')
  const now = deps?.now ?? new Date()
  if (t.expires_at && new Date(t.expires_at).getTime() <= now.getTime()) throw new DastError('E_PRECONDITION', 'target-expired')
  const wanted = new Date(now.getTime() + parsed.data.ttl_minutes * 60_000)
  // Jamais au-delà de l'échéance déjà déclarée : la recette ne prolonge pas la cible.
  const current = t.expires_at ? new Date(t.expires_at) : null
  const expiresAt = current && current.getTime() < wanted.getTime() ? current : wanted
  // Gardé : une suspension, un retrait ou une échéance survenus entre-temps l'emportent.
  const upd = await db.query(
    `UPDATE dast_targets SET created_via = 'recette', expires_at = $3, mode = 'active', active_confirmed_by = $2, active_confirmed_at = now()
      WHERE id = $1 AND state = 'active' AND kind = 'ephemeral' AND deployment_id IS NULL AND url = $4
        AND (expires_at IS NULL OR expires_at > now())`, [id, admin.id, expiresAt, t.url])
  if (!upd.rowCount) throw new DastError('E_PRECONDITION', 'target-changed')
  const requestId = await submitResolve(db, id, actor, deps)
  await writeAudit(db, {
    actor, action: 'dast.target.recette.manual', outcome: 'success', targetType: 'dast-target', targetId: id, requestId,
    details: {
      name: t.name, url: t.url, addresses: t.addresses, previous_created_via: t.created_via, not_production: true,
      ttl_minutes: parsed.data.ttl_minutes, expires_at: expiresAt.toISOString(), mode: 'active',
    },
  })
  return { target: (await getDastTarget(db, id))!, requestId }
}

/** Retour au mode passif : aucune confirmation (c'est le défaut sûr). */
export async function setPassiveMode(db: Queryable, id: string, actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const t = await mustGet(db, id)
  await db.query(`UPDATE dast_targets SET mode = 'passive', active_confirmed_by = NULL, active_confirmed_at = NULL WHERE id = $1`, [id])
  const requestId = await submitResolve(db, id, actor, deps)
  await writeAudit(db, { actor, action: 'dast.target.active.revoke', outcome: 'success', targetType: 'dast-target', targetId: id, requestId, details: { name: t.name } })
  return { target: (await getDastTarget(db, id))!, requestId }
}

/**
 * Nouvelle résolution du nom. Avec acceptChange, l'administrateur accepte les
 * nouvelles adresses que le helper a signalées (E_DAST_RESOLUTION_CHANGED).
 */
export async function resolveDastTarget(db: Queryable, id: string, acceptChange: boolean, actor: AuditActor, deps?: DastDeps): Promise<{ target: DastTarget, requestId: string }> {
  await assertHumanAdmin(db, actor.userId)
  const t = await mustGet(db, id)
  const requestId = await submitResolve(db, id, actor, deps, acceptChange)
  await writeAudit(db, {
    actor, action: acceptChange ? 'dast.target.resolution.accept' : 'dast.target.resolve', outcome: 'success',
    targetType: 'dast-target', targetId: id, requestId, details: { name: t.name, previous: t.addresses },
  })
  return { target: (await getDastTarget(db, id))!, requestId }
}

/** Remplace ou efface l'authentification de la cible (rotation d'un cookie expiré…). */
export async function setDastTargetAuth(db: Queryable, id: string, auth: TargetAuthInput | null, actor: AuditActor): Promise<DastTarget> {
  const admin = await assertHumanAdmin(db, actor.userId)
  await mustGet(db, id)
  const { rows } = await db.query<{ cred: string | null }>('SELECT auth_credential_id::text AS cred FROM dast_targets WHERE id = $1', [id])
  const cred = rows[0]?.cred ?? null
  if (auth === null) {
    await db.query('UPDATE dast_targets SET auth_credential_id = NULL WHERE id = $1', [id])
    if (cred) await deleteSecret(db, cred)
  }
  else if (cred) {
    const parsed = targetAuthSchema.safeParse(auth)
    if (!parsed.success) throw new DastError('E_VALIDATION', 'auth')
    await rotateSecret(db, cred, `${parsed.data.header}: ${parsed.data.value}`, parsed.data.header)
  }
  else {
    const newId = await storeAuth(db, auth, admin.id)
    await db.query('UPDATE dast_targets SET auth_credential_id = $2 WHERE id = $1', [id, newId])
  }
  await writeAudit(db, {
    actor, action: 'dast.target.auth', outcome: 'success', targetType: 'dast-target', targetId: id,
    details: { auth_header: auth?.header ?? null, cleared: auth === null },
  })
  return (await getDastTarget(db, id))!
}

/** Cible du projet utilisée par défaut (profil dast ou release, G9) : la plus récente active du projet. */
export async function projectDastTarget(db: Queryable, projectId: string): Promise<{ id: string } | null> {
  const { rows } = await db.query<{ id: string }>(
    `SELECT id::text FROM dast_targets
      WHERE project_id = $1 AND state = 'active' AND (expires_at IS NULL OR expires_at > now())
      ORDER BY created_at DESC, id LIMIT 1`, [projectId])
  return rows[0] ?? null
}
