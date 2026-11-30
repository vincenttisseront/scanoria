// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : administration des fournisseurs d'identité (Système >
// Identité, administrateur seulement). Toute action est tracée dans l'audit,
// jamais avec un secret.
// - Activation seulement après un essai de connexion RÉUSSI, fait par
//   l'administrateur qui active, depuis la dernière modification de la
//   configuration ou du secret.
// - Au plus un fournisseur OIDC actif.
// - Retrait : identités supprimées, comptes externes devenus orphelins
//   désactivés, secret effacé.

import type { H3Event } from 'h3'
import type { Queryable } from '../utils/db'
import { writeAudit } from '../utils/audit'
import { apiError } from '../utils/http'
import type { providerUpdateSchema, ProviderCreate } from './config'
import { ldapGroupRolesSchema, parseConfig } from './config'
import { IdpError } from './errors'
import { ldapLookup } from './providers/ldap'
import { ldapProvider, oidcProvider } from './providers'
import { deactivateOrphans, linkIdentity, LinkError, unlinkIdentity } from './provision'
import { matchedGroups, resolveRole } from './roles'
import { traceTest } from './login'
import { startOidc } from './oidc-flow'
import {
  OidcAlreadyActiveError, ProviderNameTakenError, createProvider, deleteProvider, getProvider, providerSecret, providerView,
  dropStaleIdentities, setProviderEnabled, subjectSpaceChanged, updateProvider, type ProviderRow, type ProviderView,
} from './store'
import type { z } from 'zod'

export interface AdminActor {
  userId: number
  username: string
  ip?: string | null
}

async function audit(db: Queryable, actor: AdminActor, action: string, provider: { id: string, name: string, kind: string }, details: Record<string, unknown> = {}): Promise<void> {
  await writeAudit(db, {
    actor: { type: 'user', userId: actor.userId, username: actor.username, ip: actor.ip ?? null },
    action: `identity.provider.${action}`,
    outcome: 'success',
    targetType: 'auth-provider',
    targetId: provider.id,
    details: { name: provider.name, kind: provider.kind, ...details },
  })
}

export async function requireProvider(db: Queryable, id: string | undefined): Promise<ProviderRow> {
  const row = id ? await getProvider(db, id) : null
  if (!row) throw apiError(404, 'E_NOT_FOUND')
  return row
}

export async function adminCreateProvider(db: Queryable, actor: AdminActor, input: ProviderCreate): Promise<ProviderView> {
  let row: ProviderRow
  try {
    row = await createProvider(db, input, actor.userId)
  }
  catch (err) {
    if (err instanceof ProviderNameTakenError) throw apiError(409, 'E_EXISTS')
    throw err
  }
  await audit(db, actor, 'create', row, { secret: !!input.secret, group_roles: row.group_roles.length })
  return providerView(db, row)
}

export async function adminUpdateProvider(db: Queryable, actor: AdminActor, row: ProviderRow, body: z.infer<typeof providerUpdateSchema>): Promise<ProviderView & { retest: boolean, unlinked: number }> {
  let config
  if (body.config !== undefined) {
    try {
      config = parseConfig(row.kind, body.config)
    }
    catch {
      throw apiError(400, 'E_VALIDATION', { issues: [{ path: 'config', code: 'invalid' }] })
    }
  }
  if (row.kind === 'ldap' && body.group_roles && !ldapGroupRolesSchema.safeParse(body.group_roles).success) {
    throw apiError(400, 'E_VALIDATION', { issues: [{ path: 'group_roles', code: 'ldap_group_dn' }] })
  }
  if (row.kind === 'ldap' && body.secret === null) throw apiError(400, 'E_VALIDATION', { issues: [{ path: 'secret', code: 'required' }] })
  const { row: after, retest } = await updateProvider(db, row, { config, group_roles: body.group_roles, secret: body.secret }, actor.userId)
  // Autre émetteur, autre annuaire ou autre base : un sujet ancien pourrait désigner quelqu'un d'autre.
  let unlinked: number[] = []
  if (config && subjectSpaceChanged(row.kind, row.config, after.config)) {
    const touched = await dropStaleIdentities(db, row.id, row.kind)
    unlinked = touched.length ? await deactivateOrphans(db, touched) : []
    if (touched.length) await audit(db, actor, 'unlink-stale', after, { identities: touched.length, deactivated: unlinked.length })
  }
  await audit(db, actor, 'update', after, {
    config: body.config !== undefined, group_roles: body.group_roles?.length ?? null,
    secret: body.secret === undefined ? 'unchanged' : body.secret === null ? 'removed' : 'replaced',
    ...(retest && row.enabled ? { disabled_until_tested: true } : {}),
  })
  return { ...(await providerView(db, after)), retest, unlinked: unlinked.length }
}

export interface TestResult {
  ok: boolean
  code?: string
  detail?: string | null
  /** OIDC : adresse du fournisseur où l'administrateur se connecte (essai complet). */
  redirect?: string
  username?: string
  display_name?: string | null
  role?: string | null
  groups?: string[]
  matched_groups?: string[]
}

/** Essai par l'administrateur : LDAP en direct, OIDC par une connexion réelle chez le fournisseur. */
export async function adminTestProvider(db: Queryable, event: H3Event, actor: AdminActor, row: ProviderRow, input: { username?: string, password?: string }): Promise<TestResult> {
  const fail = async (err: unknown): Promise<TestResult> => {
    const code = err instanceof IdpError ? err.code : 'E_IDP_CONFIG'
    await traceTest(db, { provider: row, actor, error: code })
    return { ok: false, code, detail: err instanceof IdpError ? err.detail : null }
  }
  try {
    const secret = await providerSecret(db, row)
    if (row.kind === 'oidc') {
      const config = oidcProvider.parse(row.config)
      await oidcProvider.test(config, { secret }, {})
      return { ok: true, redirect: await startOidc(event, row, { mode: 'test', testerId: actor.userId }) }
    }
    const config = ldapProvider.parse(row.config)
    const identity = (await ldapProvider.test(config, { secret }, input))!
    const role = resolveRole(identity.groups, row.group_roles)
    if (!role) {
      await traceTest(db, { provider: row, actor, error: 'E_IDP_NO_ROLE' })
      return { ok: false, code: 'E_IDP_NO_ROLE', username: identity.username, groups: identity.groups.slice(0, 50), matched_groups: [] }
    }
    await traceTest(db, { provider: row, actor, error: null, role, external: identity.username })
    return {
      ok: true, username: identity.username, display_name: identity.displayName ?? null, role,
      groups: identity.groups.slice(0, 50), matched_groups: matchedGroups(identity.groups, row.group_roles),
    }
  }
  catch (err) {
    return fail(err)
  }
}

/** Le dernier essai du fournisseur est-il un succès de cet administrateur ? */
async function testedBy(db: Queryable, row: ProviderRow, userId: number): Promise<boolean> {
  if (!row.last_test_at) return false
  const { rows } = await db.query<{ outcome: string, actor_user_id: string | null }>(
    `SELECT outcome, actor_user_id::text FROM audit_log
      WHERE action = 'identity.provider.test' AND target_type = 'auth-provider' AND target_id = $1
      ORDER BY id DESC LIMIT 1`,
    [row.id])
  const last = rows[0]
  return !!last && last.outcome === 'success' && Number(last.actor_user_id) === userId
}

export async function adminSetEnabled(db: Queryable, actor: AdminActor, row: ProviderRow, enabled: boolean): Promise<ProviderView> {
  if (enabled && !row.enabled) {
    if (!(await testedBy(db, row, actor.userId))) throw apiError(409, 'E_IDP_NOT_TESTED')
    try {
      await setProviderEnabled(db, row.id, true)
    }
    catch (err) {
      if (err instanceof OidcAlreadyActiveError) throw apiError(409, 'E_IDP_OIDC_ACTIVE')
      throw err
    }
  }
  else if (!enabled && row.enabled) await setProviderEnabled(db, row.id, false)
  await audit(db, actor, enabled ? 'enable' : 'disable', row)
  return providerView(db, (await getProvider(db, row.id))!)
}

export async function adminDeleteProvider(db: Queryable, actor: AdminActor, row: ProviderRow): Promise<{ deactivated: number }> {
  const { rows } = await db.query<{ user_id: string }>('SELECT user_id::text FROM user_identities WHERE provider_id = $1', [row.id])
  await deleteProvider(db, row)
  const deactivated = rows.length ? await deactivateOrphans(db, rows.map(r => Number(r.user_id))) : []
  await audit(db, actor, 'delete', row, { identities: rows.length, deactivated: deactivated.length })
  return { deactivated: deactivated.length }
}

/** Rattachement explicite ; LDAP : le sujet peut être cherché par identifiant dans l'annuaire. */
export async function adminLink(db: Queryable, actor: AdminActor, p: { userId: number, provider: ProviderRow, subject?: string, username?: string }): Promise<{ id: string, converted: boolean, subject: string }> {
  let subject = p.subject
  if (!subject) {
    if (p.provider.kind !== 'ldap' || !p.username) throw apiError(400, 'E_VALIDATION', { issues: [{ path: 'subject', code: 'required' }] })
    let found
    try {
      found = await ldapLookup(ldapProvider.parse(p.provider.config), await providerSecret(db, p.provider), p.username)
    }
    catch (err) {
      throw apiError(502, 'E_IDP', { reason: err instanceof IdpError ? err.code : 'E_IDP_CONFIG' })
    }
    if (!found) throw apiError(404, 'E_IDP', { reason: 'E_IDP_USER_NOT_FOUND' })
    subject = found.subject
  }
  let res
  try {
    res = await linkIdentity(db, { userId: p.userId, provider: p.provider, subject })
  }
  catch (err) {
    if (err instanceof LinkError) throw apiError(err.code === 'E_NOT_FOUND' ? 404 : 409, err.code)
    throw err
  }
  await writeAudit(db, {
    actor: { type: 'user', userId: actor.userId, username: actor.username, ip: actor.ip ?? null },
    action: 'identity.link', outcome: 'success', targetType: 'user', targetId: String(p.userId),
    details: { provider: p.provider.name, subject, converted_to_external: res.converted },
  })
  return { ...res, subject }
}

export async function adminUnlink(db: Queryable, actor: AdminActor, id: string): Promise<{ ok: true }> {
  const row = await unlinkIdentity(db, id)
  if (!row) throw apiError(404, 'E_NOT_FOUND')
  await writeAudit(db, {
    actor: { type: 'user', userId: actor.userId, username: actor.username, ip: actor.ip ?? null },
    action: 'identity.unlink', outcome: 'success', targetType: 'user', targetId: row.user_id,
    details: { provider: row.provider_name, subject: row.subject, username: row.username },
  })
  return { ok: true }
}
