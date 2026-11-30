// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : fournisseurs d'identité en base (auth_providers,
// migration 025). Le secret (liaison LDAP, secret client OIDC) est un
// credential chiffré ; l'API n'en montre que la présence (jamais d'indice).
// Règles :
// - un fournisseur naît désactivé ; changer sa configuration ou son secret le
//   désactive et efface son dernier essai (un nouvel essai réussi est exigé) ;
// - la correspondance groupes → rôles se change sans nouvel essai ;
// - au plus un fournisseur OIDC actif (index unique de la migration 025).

import type { Queryable } from '../utils/db'
import { decryptSecret, deleteSecret, encryptSecret, rotateSecret, secretInfo } from '../utils/secrets'
import { parseConfig, type LdapConfig, type OidcConfig, type ProviderCreate } from './config'
import type { GroupRole } from './roles'

export type ProviderKind = 'ldap' | 'oidc'

export interface ProviderRow {
  id: string
  kind: ProviderKind
  name: string
  config: Record<string, unknown>
  credential_id: string | null
  group_roles: GroupRole[]
  enabled: boolean
  last_error: string | null
  last_test_at: string | null
  created_at: string
  updated_at: string
}

export interface ProviderView extends Omit<ProviderRow, 'credential_id'> {
  secret: { present: boolean, hint: string | null }
  identities: number
}

const ts = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS ${col}`
const COLS = `id::text, kind, name, config, credential_id::text, group_roles, enabled, last_error,
  ${ts('last_test_at')}, ${ts('created_at')}, ${ts('updated_at')}`

export async function listProviders(db: Queryable, opts: { enabledOnly?: boolean, kind?: ProviderKind } = {}): Promise<ProviderRow[]> {
  const { rows } = await db.query<ProviderRow>(
    `SELECT ${COLS} FROM auth_providers
      WHERE ($1::boolean IS NOT TRUE OR enabled) AND ($2::text IS NULL OR kind = $2)
      ORDER BY name`,
    [opts.enabledOnly ?? false, opts.kind ?? null])
  return rows
}

export async function getProvider(db: Queryable, id: string): Promise<ProviderRow | null> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return null
  const { rows } = await db.query<ProviderRow>(`SELECT ${COLS} FROM auth_providers WHERE id = $1`, [id])
  return rows[0] ?? null
}

/** Vue de l'API : jamais la valeur du secret. */
export async function providerView(db: Queryable, row: ProviderRow): Promise<ProviderView> {
  const info = await secretInfo(db, row.credential_id)
  const { rows } = await db.query<{ n: number }>('SELECT count(*)::int AS n FROM user_identities WHERE provider_id = $1', [row.id])
  const { credential_id: _omit, ...rest } = row
  // Présence seulement : même 4 caractères d'un mot de passe de liaison choisi par une personne en disent trop.
  return { ...rest, secret: { present: !!info, hint: null }, identities: rows[0]?.n ?? 0 }
}

export class ProviderNameTakenError extends Error {}

export async function createProvider(db: Queryable, input: ProviderCreate, createdBy: number): Promise<ProviderRow> {
  const credentialId = input.secret
    ? await encryptSecret(db, { kind: input.kind === 'ldap' ? 'ldap-bind' : 'idp-secret', value: input.secret, createdBy })
    : null
  try {
    const { rows } = await db.query<ProviderRow>(
      `INSERT INTO auth_providers (kind, name, config, credential_id, group_roles, created_by)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING ${COLS}`,
      [input.kind, input.name, JSON.stringify(input.config), credentialId, JSON.stringify(input.group_roles), createdBy])
    return rows[0]!
  }
  catch (err) {
    if (credentialId) await deleteSecret(db, credentialId)
    if ((err as { code?: string }).code === '23505') throw new ProviderNameTakenError()
    throw err
  }
}

export interface ProviderPatch {
  config?: LdapConfig | OidcConfig
  group_roles?: GroupRole[]
  secret?: string | null
}

/** Modifie un fournisseur ; rend la ligne et l'indication « essai à refaire ». */
export async function updateProvider(db: Queryable, row: ProviderRow, patch: ProviderPatch, userId: number): Promise<{ row: ProviderRow, retest: boolean }> {
  let credentialId = row.credential_id
  if (patch.secret !== undefined) {
    if (patch.secret === null) {
      if (credentialId) await deleteSecret(db, credentialId)
      credentialId = null
    }
    else if (credentialId) await rotateSecret(db, credentialId, patch.secret)
    else credentialId = await encryptSecret(db, { kind: row.kind === 'ldap' ? 'ldap-bind' : 'idp-secret', value: patch.secret, createdBy: userId })
  }
  const configChanged = patch.config !== undefined && JSON.stringify(patch.config) !== JSON.stringify(parseConfig(row.kind, row.config))
  const retest = configChanged || patch.secret !== undefined
  const { rows } = await db.query<ProviderRow>(
    `UPDATE auth_providers SET
            config = COALESCE($2::jsonb, config),
            group_roles = COALESCE($3::jsonb, group_roles),
            credential_id = $4,
            enabled = CASE WHEN $5 THEN false ELSE enabled END,
            last_test_at = CASE WHEN $5 THEN NULL ELSE last_test_at END,
            last_error = CASE WHEN $5 THEN NULL ELSE last_error END,
            updated_at = now()
      WHERE id = $1 RETURNING ${COLS}`,
    [row.id, patch.config ? JSON.stringify(patch.config) : null, patch.group_roles ? JSON.stringify(patch.group_roles) : null, credentialId, retest])
  // À réessayer : plus aucune session ouverte par ce fournisseur tant qu'il n'est pas réactivé.
  if (retest) await revokeProviderSessions(db, row.id)
  return { row: rows[0]!, retest }
}

/**
 * Sessions ouvertes par les comptes rattachés à ce fournisseur, révoquées
 * (désactivation d'urgence, configuration à réessayer). Rend leur nombre.
 */
export async function revokeProviderSessions(db: Queryable, providerId: string): Promise<number> {
  const { rowCount } = await db.query(
    `UPDATE sessions s SET revoked_at = now()
      WHERE s.revoked_at IS NULL
        AND s.user_id IN (SELECT ui.user_id FROM user_identities ui JOIN users u ON u.id = ui.user_id
                           WHERE ui.provider_id = $1 AND u.auth_source <> 'local')`,
    [providerId])
  return rowCount ?? 0
}

/**
 * L'espace des sujets change-t-il ? OIDC : un « sub » n'est unique que pour son
 * émetteur. LDAP : un sujet « dn: » ne vaut que pour l'annuaire et la base où il
 * a été lu (entryUUID et objectGUID sont stables, eux).
 */
export function subjectSpaceChanged(kind: ProviderKind, before: Record<string, unknown>, after: Record<string, unknown>): boolean {
  if (kind === 'oidc') return before.issuer !== after.issuer
  const host = (u: unknown) => {
    try {
      return new URL(String(u)).hostname.toLowerCase()
    }
    catch {
      return ''
    }
  }
  return host(before.url) !== host(after.url) || String(before.user_base).toLowerCase() !== String(after.user_base).toLowerCase()
}

/** Rattachements qui ne valent plus dans le nouvel espace de sujets : supprimés, rend les comptes touchés. */
export async function dropStaleIdentities(db: Queryable, providerId: string, kind: ProviderKind): Promise<number[]> {
  const { rows } = await db.query<{ user_id: string }>(
    `DELETE FROM user_identities WHERE provider_id = $1 AND ($2 OR subject LIKE 'dn:%') RETURNING user_id::text`,
    [providerId, kind === 'oidc'])
  return rows.map(r => Number(r.user_id))
}

export async function recordTest(db: Queryable, id: string, error: string | null): Promise<void> {
  await db.query(
    `UPDATE auth_providers SET last_test_at = CASE WHEN $2::text IS NULL THEN now() ELSE NULL END, last_error = $2 WHERE id = $1`,
    [id, error ? error.slice(0, 2000) : null])
}

export class OidcAlreadyActiveError extends Error {}

export async function setProviderEnabled(db: Queryable, id: string, enabled: boolean): Promise<void> {
  try {
    await db.query('UPDATE auth_providers SET enabled = $2 WHERE id = $1', [id, enabled])
    if (!enabled) await revokeProviderSessions(db, id)
  }
  catch (err) {
    if ((err as { code?: string }).code === '23505') throw new OidcAlreadyActiveError()
    throw err
  }
}

export async function deleteProvider(db: Queryable, row: ProviderRow): Promise<void> {
  await db.query('DELETE FROM auth_providers WHERE id = $1', [row.id])
  if (row.credential_id) await deleteSecret(db, row.credential_id)
}

/** Secret déchiffré (côté serveur seulement, jamais rendu par l'API). */
export async function providerSecret(db: Queryable, row: ProviderRow): Promise<string | null> {
  if (!row.credential_id) return null
  return (await decryptSecret(db, row.credential_id)).value
}
