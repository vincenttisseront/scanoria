// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : connexion par l'annuaire depuis le formulaire de la page
// de connexion, et traces communes de toute connexion.
// - L'annuaire n'est essayé que si aucun compte LOCAL ne porte l'identifiant
//   (un compte local en échec n'est jamais retenté ailleurs).
// - Un compte externe désactivé ou verrouillé est refusé sans interroger
//   l'annuaire ; un mauvais mot de passe compte dans le même verrouillage que
//   les comptes locaux (mêmes seuil et durée).
// - Chaque connexion (réussie, refusée, verrouillée) est tracée dans l'audit,
//   sans mot de passe ni jeton ; un verrouillage émet « login.failed ».

import type { Queryable } from '../utils/db'
import type { AuthSettings } from '../utils/settings'
import { writeAudit } from '../utils/audit'
import { burnPasswordCheck } from '../utils/password'
import { recordLoginFailure } from '../utils/users'
import { notify } from '../notify'
import { IdpError } from './errors'
import { ldapProvider } from './providers'
import { normalizeUsername } from './roles'
import { signInExternal, type SignInRefusal } from './provision'
import { listProviders, providerSecret, recordTest, type ProviderRow } from './store'

export type LoginMethod = 'local' | 'ldap' | 'oidc'

export type DirectoryOutcome
  = | { ok: true, userId: number, username: string, provider: ProviderRow, created: boolean }
    | { ok: false, reason: SignInRefusal | 'bad-password' | 'unknown' | 'unavailable' | 'not-found', provider: ProviderRow | null, userId?: number, lockedNow?: boolean, subject?: string }

interface ExternalUser {
  id: string
  is_active: boolean
  locked: boolean
  provider_ids: string[] | null
}

async function externalUser(db: Queryable, username: string): Promise<ExternalUser | null> {
  const { rows } = await db.query<ExternalUser>(
    `SELECT u.id::text, u.is_active, (u.locked_until IS NOT NULL AND u.locked_until > now()) AS locked,
            (SELECT array_agg(ui.provider_id::text) FROM user_identities ui WHERE ui.user_id = u.id) AS provider_ids
       FROM users u WHERE u.username = $1 AND u.auth_source <> 'local'`,
    [username])
  return rows[0] ?? null
}

/** Connexion par les annuaires LDAP actifs, dans l'ordre de leur nom. */
export async function directoryLogin(db: Queryable, username: string, password: string, settings: AuthSettings): Promise<DirectoryOutcome> {
  const providers = await listProviders(db, { enabledOnly: true, kind: 'ldap' })
  if (!providers.length) return { ok: false, reason: 'unknown', provider: null }
  // Même forme que les identifiants enregistrés : la casse ne contourne pas le verrouillage.
  const normalized = normalizeUsername(username)
  const known = normalized ? await externalUser(db, normalized) : null
  if (known && (!known.is_active || known.locked)) {
    await burnPasswordCheck(password)
    return { ok: false, reason: known.is_active ? 'locked' : 'inactive', provider: null, userId: Number(known.id) }
  }
  let unavailable: ProviderRow | null = null
  for (const provider of providers) {
    let identity
    try {
      const config = ldapProvider.parse(provider.config)
      identity = await ldapProvider.authenticate!(config, { secret: await providerSecret(db, provider) }, username, password)
    }
    catch (err) {
      const code = err instanceof IdpError ? err.code : 'E_IDP_CONFIG'
      if (code === 'E_IDP_USER_NOT_FOUND') {
        // Jamais de désactivation ici (une connexion anonyme ne doit rien pouvoir fermer) :
        // la synchronisation authentifiée s'en charge. Échec neutre pour un compte connu.
        if (known?.provider_ids?.includes(provider.id)) {
          await burnPasswordCheck(password)
          return { ok: false, reason: 'not-found', provider, userId: Number(known.id) }
        }
        continue
      }
      if (code === 'E_IDP_BAD_PASSWORD') {
        const lockedNow = known ? await recordLoginFailure(db, Number(known.id), settings) : false
        return { ok: false, reason: 'bad-password', provider, userId: known ? Number(known.id) : undefined, lockedNow }
      }
      // Annuaire injoignable ou mal configuré : signalé sur le fournisseur, le suivant est essayé.
      await db.query('UPDATE auth_providers SET last_error = $2 WHERE id = $1', [provider.id, code]).catch(() => {})
      unavailable = provider
      continue
    }
    const outcome = await signInExternal(db, provider, identity)
    if (outcome.ok) return { ok: true, userId: outcome.userId, username: outcome.username, provider, created: outcome.created }
    return { ok: false, reason: outcome.reason, provider, userId: outcome.userId, subject: identity.subject }
  }
  return unavailable ? { ok: false, reason: 'unavailable', provider: unavailable } : { ok: false, reason: 'unknown', provider: null }
}

export interface LoginTrace {
  outcome: 'success' | 'failure'
  method: LoginMethod
  provider?: ProviderRow | null
  username: string
  userId?: number | null
  reason?: string
  lockedNow?: boolean
  /** Sujet du fournisseur (non secret) : permet à l'administrateur un rattachement explicite. */
  subject?: string
  created?: boolean
  ip?: string | null
}

/** Audit de toute connexion, et « login.failed » quand un compte vient d'être verrouillé. */
export async function traceLogin(db: Queryable, t: LoginTrace, settings: AuthSettings): Promise<void> {
  // Identifiant d'un compte inconnu jamais recopié : un mot de passe tapé par erreur dans ce champ n'entre pas dans l'audit.
  const shown = t.userId ? t.username.slice(0, 64) : '(inconnu)'
  t = { ...t, username: shown }
  await writeAudit(db, {
    actor: t.outcome === 'success'
      ? { type: 'user', userId: t.userId ?? null, username: t.username.slice(0, 64), ip: t.ip ?? null }
      : { type: 'anonymous', userId: t.userId ?? null, username: t.username.slice(0, 64), ip: t.ip ?? null },
    action: 'auth.login',
    outcome: t.outcome,
    targetType: 'user',
    targetId: t.userId ? String(t.userId) : null,
    details: {
      method: t.method,
      ...(t.provider ? { provider: t.provider.name, provider_id: t.provider.id } : {}),
      ...(t.reason ? { reason: t.reason } : {}),
      ...(t.outcome === 'failure' ? { locked_now: t.lockedNow ?? false } : {}),
      ...(t.subject ? { subject: t.subject.slice(0, 512) } : {}),
      ...(t.created ? { provisioned: true } : {}),
    },
  })
  if (t.lockedNow && t.userId) {
    const { rows } = await db.query<{ until: string | null }>(
      `SELECT to_char(locked_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS until FROM users WHERE id = $1`, [t.userId])
    await notify(db, {
      event: 'login.failed',
      dedupKey: `login.failed:${t.userId}:${rows[0]?.until ?? 'locked'}`,
      data: {
        title: `account ${t.username.slice(0, 64)} locked after repeated failures`,
        facts: { account: t.username.slice(0, 64), method: t.method, provider: t.provider?.name ?? null, failures: settings.lockoutThreshold, locked_minutes: settings.lockoutMinutes },
        link: '/system/audit',
      },
    }).catch(() => 0)
  }
}

/** Essai réussi ou échoué d'un fournisseur : enregistré et tracé (l'activation l'exige). */
export async function traceTest(db: Queryable, p: { provider: ProviderRow, actor: { userId: number, username: string, ip?: string | null }, error: string | null, role?: string | null, external?: string | null }): Promise<void> {
  await recordTest(db, p.provider.id, p.error)
  await writeAudit(db, {
    actor: { type: 'user', userId: p.actor.userId, username: p.actor.username, ip: p.actor.ip ?? null },
    action: 'identity.provider.test',
    outcome: p.error ? 'failure' : 'success',
    targetType: 'auth-provider',
    targetId: p.provider.id,
    details: { name: p.provider.name, kind: p.provider.kind, ...(p.error ? { code: p.error } : { role: p.role ?? null, external_username: p.external ?? null }) },
  })
}
