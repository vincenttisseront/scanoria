// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Runners CI (0.9, chantier D, CLAUDE.md § 8, contrat 48). La console crée la
// ligne runner_registrations et le jeton chiffré (runner-token), puis dépose
// register-runner ; le helper root relit la ligne, déchiffre le jeton lui-même
// et ferme la sortie réseau sur la forge. Règles fixes :
//   - GitHub : dépôts privés seulement. La visibilité de la portée est relue
//     par l'API à l'enregistrement, puis toutes les 15 minutes, et par le
//     runner lui-même à chaque démarrage ; une portée publique est refusée
//     (public-repository) et retirée ;
//   - GitHub : la note de facturation (version GITHUB_BILLING_VERSION) doit
//     avoir été lue et acceptée par un administrateur (billing-unverified) ;
//   - Forgejo : le jeton d'enregistrement est demandé à la forge avec son
//     jeton enregistré (principe 8) ; à défaut, l'administrateur le colle ;
//   - aucun jeton ne sort jamais d'une réponse d'API, de l'audit ni d'un journal.

import { dirname, join } from 'node:path'
import { readFile } from 'node:fs/promises'
import { z } from 'zod'
import { getPool, type Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { deleteSecret, encryptSecret } from '../utils/secrets'
import { submitRequest, type Requester } from '../utils/requests'
import { findModule, readCatalogIndex, readModulesState } from '../utils/catalog'
import type { ConsoleConfig } from '../utils/config'
import { getForge, forgeAccess, type ForgeRow } from '../forges/index'
import { ForgeError } from '../forges/http'
import { forgejoRegistrationToken, scopeVisibility } from '../forges/runners'
import {
  DEFAULT_RUNNER_LABEL, GITHUB_BILLING_SETTING, GITHUB_BILLING_VERSION, RUNNER_LABEL_RE, RUNNER_SCOPE_RE, RUNNER_TOKEN_RE,
  type RunnerForge, type RunnerRefusal, type RunnerRegistration, type RunnerStatus,
} from '#shared/runners'
import { MODULE_ID_RE, uuidSchema } from '#shared/schemas'

export class RunnerError extends Error {
  constructor(public readonly code: 'E_NOT_INSTALLED' | 'E_PRECONDITION' | 'E_EXISTS' | 'E_NOT_FOUND' | 'E_VALIDATION', public readonly reason?: string) {
    super(reason ? `${code}: ${reason}` : code)
    this.name = 'RunnerError'
  }
}

export const registrationInputSchema = z.strictObject({
  module_id: z.string().regex(MODULE_ID_RE),
  forge_id: uuidSchema,
  scope: z.string().regex(RUNNER_SCOPE_RE).refine(s => !s.split('/').some(p => p === '.' || p === '..')),
  labels: z.array(z.string().regex(RUNNER_LABEL_RE)).max(20).default([DEFAULT_RUNNER_LABEL])
    .refine(l => new Set(l).size === l.length),
  /** Jeton d'enregistrement (Forgejo, facultatif) ou jeton d'accès à grain fin (GitHub, obligatoire). */
  token: z.string().regex(RUNNER_TOKEN_RE).optional(),
})
export type RegistrationInput = z.infer<typeof registrationInputSchema>

export interface BillingAck {
  version: string
  accepted: boolean
  by: string | null
  at: string | null
}

/** Dépendances remplaçables en test (forge simulée). */
export interface RunnerDeps {
  visibility?: typeof scopeVisibility
  registrationToken?: typeof forgejoRegistrationToken
}

const ts = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export function runnersStateFile(cfg: Pick<ConsoleConfig, 'stateFile'>): string {
  return process.env.NUXT_RUNNERS_STATE_FILE || join(dirname(cfg.stateFile), 'runners.json')
}

const publishedSchema = z.object({
  registrations: z.record(z.string(), z.object({
    module_id: z.string(),
    active: z.boolean(),
    addresses: z.array(z.string().max(45)).max(64),
  }).passthrough()),
}).passthrough()

/** État publié par le helper (/run/scanoria/runners.json) ; vide s'il est absent ou illisible. */
export async function readRunnersState(path: string): Promise<z.infer<typeof publishedSchema>['registrations']> {
  try {
    const parsed = publishedSchema.safeParse(JSON.parse(await readFile(path, 'utf8')))
    return parsed.success ? parsed.data.registrations : {}
  }
  catch {
    return {}
  }
}

interface Row {
  id: string
  module_id: string
  forge_id: string
  forge_name: string
  forge_kind: string
  scope: string
  labels: string[]
  status: RunnerStatus
  refused_reason: RunnerRefusal | null
  error: string | null
  credential_id: string | null
  created_at: string
  registered_at: string | null
  req_id: string | null
  req_status: string | null
  req_code: string | null
}

const SELECT = `SELECT r.id::text, r.module_id, r.forge_id::text, f.name AS forge_name, f.kind AS forge_kind, r.scope, r.labels,
    r.status, r.refused_reason, r.error, r.credential_id::text, ${ts('r.created_at')} AS created_at,
    ${ts('r.registered_at')} AS registered_at, q.id::text AS req_id, q.status AS req_status, q.code AS req_code
  FROM runner_registrations r JOIN forges f ON f.id = r.forge_id
  LEFT JOIN LATERAL (SELECT id, status, code FROM helper_requests
                      WHERE type IN ('register-runner', 'unregister-runner') AND params->>'registration_id' = r.id::text
                      ORDER BY created_at DESC LIMIT 1) q ON true`

function toApi(r: Row, state: Awaited<ReturnType<typeof readRunnersState>>): RunnerRegistration {
  const pub = state[r.id]
  return {
    id: r.id,
    module_id: r.module_id,
    forge_id: r.forge_id,
    forge_name: r.forge_name,
    forge_kind: r.forge_kind as RunnerForge,
    scope: r.scope,
    labels: r.labels,
    status: r.status,
    refused_reason: r.refused_reason,
    error: r.error,
    created_at: r.created_at,
    registered_at: r.registered_at,
    active: pub && pub.module_id === r.module_id ? pub.active : null,
    addresses: pub && pub.module_id === r.module_id ? pub.addresses : [],
    request: r.req_id ? { id: r.req_id, status: r.req_status ?? 'pending', code: r.req_code } : null,
  }
}

export async function listRegistrations(db: Queryable, cfg: Pick<ConsoleConfig, 'stateFile'>, moduleId?: string): Promise<RunnerRegistration[]> {
  const { rows } = await db.query<Row>(`${SELECT} ${moduleId ? 'WHERE r.module_id = $1' : ''} ORDER BY r.created_at DESC, r.id LIMIT 200`,
    moduleId ? [moduleId] : [])
  const state = await readRunnersState(runnersStateFile(cfg))
  return rows.map(r => toApi(r, state))
}

export async function getRegistration(db: Queryable, cfg: Pick<ConsoleConfig, 'stateFile'>, id: string): Promise<RunnerRegistration | null> {
  if (!uuidSchema.safeParse(id).success) return null
  const { rows } = await db.query<Row>(`${SELECT} WHERE r.id = $1`, [id])
  return rows[0] ? toApi(rows[0], await readRunnersState(runnersStateFile(cfg))) : null
}

// --------------------------------------------------------------------------
// Note de facturation GitHub
// --------------------------------------------------------------------------

export async function getBillingAck(db: Queryable): Promise<BillingAck | null> {
  const { rows } = await db.query<{ value: unknown }>('SELECT value FROM appliance_settings WHERE key = $1', [GITHUB_BILLING_SETTING])
  const v = rows[0]?.value as Partial<BillingAck> | undefined
  if (!v || typeof v.version !== 'string') return null
  return { version: v.version, accepted: v.accepted === true, by: typeof v.by === 'string' ? v.by : null, at: typeof v.at === 'string' ? v.at : null }
}

export function billingAccepted(ack: BillingAck | null): boolean {
  return !!ack && ack.accepted && ack.version === GITHUB_BILLING_VERSION
}

/** Acceptation de la note en vigueur par un administrateur (tracée). */
export async function acceptBilling(db: Queryable, actor: AuditActor, version: string): Promise<BillingAck> {
  if (version !== GITHUB_BILLING_VERSION) throw new RunnerError('E_PRECONDITION', 'billing-note-outdated')
  const ack: BillingAck = { version, accepted: true, by: actor.username ?? null, at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') }
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at, updated_by) VALUES ($1, $2, now(), $3)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
    [GITHUB_BILLING_SETTING, JSON.stringify(ack), actor.userId ?? null])
  await writeAudit(db, { actor, action: 'runners.billing.accept', outcome: 'success', targetType: 'setting', targetId: GITHUB_BILLING_SETTING, details: { version } })
  return ack
}

// --------------------------------------------------------------------------
// Module runner installé
// --------------------------------------------------------------------------

/** Forge desservie par un module runner installé, actif et sain. */
export async function runnerModuleForge(cfg: Pick<ConsoleConfig, 'catalogIndexFile' | 'modulesStateFile'>, moduleId: string): Promise<RunnerForge> {
  const [state, index] = await Promise.all([readModulesState(cfg.modulesStateFile), readCatalogIndex(cfg.catalogIndexFile)])
  const inst = state.modules.find(m => m.id === moduleId)
  if (!inst || inst.type !== 'runner') throw new RunnerError('E_NOT_INSTALLED')
  if (!inst.enabled || inst.status !== 'healthy') throw new RunnerError('E_PRECONDITION', 'module-not-healthy')
  const forge = findModule(index, moduleId, inst.version)?.runner?.forge ?? findModule(index, moduleId)?.runner?.forge
  if (forge !== 'forgejo' && forge !== 'github') throw new RunnerError('E_PRECONDITION', 'module-without-forge')
  return forge
}

// --------------------------------------------------------------------------
// Enregistrement et retrait
// --------------------------------------------------------------------------

export interface RunnerContext {
  cfg: Pick<ConsoleConfig, 'stateFile' | 'requestsDir' | 'catalogIndexFile' | 'modulesStateFile'>
  actor: AuditActor
  requester: Requester
  deps?: RunnerDeps
}

async function upsert(db: Queryable, input: RegistrationInput, ctx: RunnerContext, set: { status: RunnerStatus, refused_reason: RunnerRefusal | null, credential_id: string | null }): Promise<string> {
  const { rows } = await db.query<{ id: string }>(
    `INSERT INTO runner_registrations (module_id, forge_id, scope, labels, credential_id, status, refused_reason, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
     ON CONFLICT (module_id, forge_id, scope) DO UPDATE
        SET labels = EXCLUDED.labels, credential_id = EXCLUDED.credential_id, status = EXCLUDED.status,
            refused_reason = EXCLUDED.refused_reason, error = NULL, registered_at = NULL
      -- Deux demandes simultanées : seule la première reprend la ligne.
      WHERE runner_registrations.status NOT IN ('pending', 'registered')
     RETURNING id::text`,
    [input.module_id, input.forge_id, input.scope, input.labels, set.credential_id, set.status, set.refused_reason, ctx.actor.userId ?? null])
  if (!rows[0]) {
    if (set.credential_id) await deleteSecret(db, set.credential_id)
    throw new RunnerError('E_EXISTS')
  }
  return rows[0].id
}

/**
 * Crée (ou reprend) un enregistrement. Un refus est enregistré comme tel, avec
 * sa raison, et rien n'est déposé au helper. Rend l'enregistrement et, s'il est
 * accepté, l'identifiant de la demande register-runner.
 */
export async function createRegistration(db: Queryable, input: RegistrationInput, ctx: RunnerContext): Promise<{ registration: RunnerRegistration, requestId: string | null }> {
  const kind = await runnerModuleForge(ctx.cfg, input.module_id)
  const forge = await getForge(db, input.forge_id)
  if (!forge) throw new RunnerError('E_NOT_FOUND', 'forge')
  if (forge.kind !== kind) throw new RunnerError('E_PRECONDITION', 'forge-kind-mismatch')
  const existing = await db.query<{ id: string, status: RunnerStatus, credential_id: string | null }>(
    'SELECT id::text, status, credential_id::text FROM runner_registrations WHERE module_id = $1 AND forge_id = $2 AND scope = $3',
    [input.module_id, input.forge_id, input.scope])
  const prev = existing.rows[0]
  if (prev && (prev.status === 'pending' || prev.status === 'registered')) throw new RunnerError('E_EXISTS')

  const refuse = async (reason: RunnerRefusal) => {
    if (prev?.credential_id) await deleteSecret(db, prev.credential_id)
    const id = await upsert(db, input, ctx, { status: 'refused', refused_reason: reason, credential_id: null })
    await writeAudit(db, {
      actor: ctx.actor, action: 'runners.register', outcome: 'denied', targetType: 'runner-registration', targetId: id,
      details: { module: input.module_id, forge: forge.name, scope: input.scope, reason },
    })
    return { registration: (await getRegistration(db, ctx.cfg, id))!, requestId: null }
  }

  let token = input.token ?? null
  if (kind === 'github') {
    if (!billingAccepted(await getBillingAck(db))) return refuse('billing-unverified')
    const visibility = await (ctx.deps?.visibility ?? scopeVisibility)(await forgeAccess(db, forge), input.scope).catch(() => null)
    if (visibility === null) return refuse('forge-unreachable')
    if (visibility !== 'private') return refuse('public-repository')
    if (!token) throw new RunnerError('E_VALIDATION', 'token-required')
  }
  else if (!token) {
    try {
      token = await (ctx.deps?.registrationToken ?? forgejoRegistrationToken)(await forgeAccess(db, forge), input.scope)
    }
    catch {
      return refuse('forge-unreachable')
    }
  }

  if (prev?.credential_id) await deleteSecret(db, prev.credential_id)
  const credentialId = await encryptSecret(db, { kind: 'runner-token', value: token!, createdBy: ctx.actor.userId ?? null })
  const id = await upsert(db, input, ctx, { status: 'pending', refused_reason: null, credential_id: credentialId })
  const req = await submitRequest(db, ctx.cfg.requestsDir, 'register-runner', { module_id: input.module_id, registration_id: id }, ctx.requester)
  await writeAudit(db, {
    actor: ctx.actor, action: 'runners.register', outcome: 'success', targetType: 'runner-registration', targetId: id, requestId: req.id,
    details: { module: input.module_id, forge: forge.name, scope: input.scope, labels: input.labels, token_source: input.token ? 'administrator' : 'forge' },
  })
  return { registration: (await getRegistration(db, ctx.cfg, id))!, requestId: req.id }
}

/** Retrait : la forge oublie le runner quand elle le permet, le helper ferme tout. */
export async function removeRegistration(db: Queryable, id: string, ctx: RunnerContext & { removeFromForge?: (forge: ForgeRow, scope: string, id: string) => Promise<unknown> }): Promise<{ registration: RunnerRegistration, requestId: string | null }> {
  const reg = await getRegistration(db, ctx.cfg, id)
  if (!reg) throw new RunnerError('E_NOT_FOUND')
  if (reg.status === 'removed') return { registration: reg, requestId: null }
  if (reg.status === 'refused') {
    await db.query(`UPDATE runner_registrations SET status = 'removed', refused_reason = NULL WHERE id = $1`, [id])
    await writeAudit(db, { actor: ctx.actor, action: 'runners.unregister', outcome: 'success', targetType: 'runner-registration', targetId: id, details: { module: reg.module_id } })
    return { registration: (await getRegistration(db, ctx.cfg, id))!, requestId: null }
  }
  const forge = await getForge(db, reg.forge_id)
  let forgeRemoved: 'ok' | 'failed' | 'skipped' = 'skipped'
  if (forge && ctx.removeFromForge) {
    forgeRemoved = await ctx.removeFromForge(forge, reg.scope, id).then(() => 'ok' as const, () => 'failed' as const)
  }
  const req = await submitRequest(db, ctx.cfg.requestsDir, 'unregister-runner', { module_id: reg.module_id, registration_id: id }, ctx.requester)
  await writeAudit(db, {
    actor: ctx.actor, action: 'runners.unregister', outcome: 'success', targetType: 'runner-registration', targetId: id, requestId: req.id,
    details: { module: reg.module_id, forge: reg.forge_name, scope: reg.scope, forge_removed: forgeRemoved },
  })
  return { registration: (await getRegistration(db, ctx.cfg, id))!, requestId: req.id }
}

// --------------------------------------------------------------------------
// Résultats du helper et vérification périodique
// --------------------------------------------------------------------------

interface HelperResult {
  id: string
  type: 'register-runner' | 'unregister-runner'
  status: string
  code: string | null
  message: string | null
  registration_id: string
}

/** Range les résultats register-runner / unregister-runner pas encore appliqués. */
export async function applyRunnerResults(db: Queryable): Promise<number> {
  const { rows } = await db.query<HelperResult>(
    `SELECT id::text, type, status, code, message, params->>'registration_id' AS registration_id FROM helper_requests
      WHERE type IN ('register-runner', 'unregister-runner') AND status IN ('ok', 'error', 'rejected', 'lost')
        AND NOT (params ? 'applied') ORDER BY created_at LIMIT 50`)
  for (const r of rows) {
    // Marqué appliqué après le traitement : une erreur en cours le fait reprendre
    // au passage suivant (mises à jour idempotentes).
    if (uuidSchema.safeParse(r.registration_id).success) await applyOne(db, r)
    await db.query(`UPDATE helper_requests SET params = params || '{"applied": true}'::jsonb WHERE id = $1`, [r.id])
  }
  return rows.length
}

async function applyOne(db: Queryable, r: HelperResult): Promise<void> {
  const ok = r.status === 'ok'
  const failure = `${r.code ?? 'E_INTERNAL'}${r.message ? `: ${r.message}` : ''}`.slice(0, 1000)
  if (r.type === 'register-runner') {
    if (ok) {
      await db.query(`UPDATE runner_registrations SET status = 'registered', registered_at = now(), error = NULL
                       WHERE id = $1 AND status = 'pending'`, [r.registration_id])
    }
    else if (r.code === 'E_RUNNER_BILLING') {
      await db.query(`UPDATE runner_registrations SET status = 'refused', refused_reason = 'billing-unverified', error = $2
                       WHERE id = $1 AND status = 'pending'`, [r.registration_id, failure])
    }
    else if (r.code === 'E_RUNNER_FORGE') {
      await db.query(`UPDATE runner_registrations SET status = 'refused', refused_reason = 'forge-unreachable', error = $2
                       WHERE id = $1 AND status = 'pending'`, [r.registration_id, failure])
    }
    else {
      await db.query(`UPDATE runner_registrations SET status = 'error', error = $2 WHERE id = $1 AND status = 'pending'`, [r.registration_id, failure])
    }
  }
  else if (ok) {
    const cur = await db.query<{ credential_id: string | null }>('SELECT credential_id::text FROM runner_registrations WHERE id = $1', [r.registration_id])
    // Un refus (portée devenue publique) reste affiché avec sa raison ; sinon : retiré.
    await db.query(
      `UPDATE runner_registrations
          SET status = CASE WHEN status = 'refused' THEN 'refused' ELSE 'removed' END,
              refused_reason = CASE WHEN status = 'refused' THEN refused_reason ELSE NULL END,
              registered_at = NULL, credential_id = NULL, error = NULL
        WHERE id = $1`, [r.registration_id])
    const c = cur.rows[0]?.credential_id
    if (c) await deleteSecret(db, c)
  }
  else {
    await db.query(`UPDATE runner_registrations SET error = $2 WHERE id = $1`, [r.registration_id, failure])
  }
}

/** Enregistrements encore actifs d'un module runner (désinstallation refusée tant qu'il y en a). */
export async function activeRunnerRegistrations(moduleId: string, db: Queryable = getPool()): Promise<number> {
  const { rows } = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM runner_registrations WHERE module_id = $1 AND status IN ('pending', 'registered', 'error')`, [moduleId])
  return rows[0]?.n ?? 0
}

/**
 * GitHub : visibilité relue pour chaque runner enregistré ; une portée devenue
 * publique est refusée (public-repository) et retirée sans attendre.
 */
export async function recheckVisibility(db: Queryable, ctx: Omit<RunnerContext, 'actor'>): Promise<number> {
  const { rows } = await db.query<{ id: string, module_id: string, forge_id: string, scope: string }>(
    `SELECT r.id::text, r.module_id, r.forge_id::text, r.scope FROM runner_registrations r JOIN forges f ON f.id = r.forge_id
      WHERE f.kind = 'github' AND r.status IN ('pending', 'registered') ORDER BY r.created_at LIMIT 200`)
  let refused = 0
  for (const r of rows) {
    const forge = await getForge(db, r.forge_id)
    if (!forge) continue
    let vis: string | null
    try {
      vis = await (ctx.deps?.visibility ?? scopeVisibility)(await forgeAccess(db, forge), r.scope)
    }
    catch (err) {
      // Forge injoignable : le runner relit lui-même la visibilité à chaque démarrage.
      if (!(err instanceof ForgeError)) throw err
      continue
    }
    if (vis === 'private') continue
    await db.query(`UPDATE runner_registrations SET status = 'refused', refused_reason = 'public-repository' WHERE id = $1`, [r.id])
    const req = await submitRequest(db, ctx.cfg.requestsDir, 'unregister-runner', { module_id: r.module_id, registration_id: r.id }, ctx.requester)
    await writeAudit(db, {
      actor: { type: 'system' }, action: 'runners.refuse', outcome: 'success', targetType: 'runner-registration', targetId: r.id, requestId: req.id,
      details: { module: r.module_id, scope: r.scope, reason: 'public-repository' },
    })
    refused++
  }
  return refused
}
