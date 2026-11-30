// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A, contrat 55) : comptes de la console pour les identités
// externes.
// - Aucun rôle implicite : sans groupe correspondant, la connexion est
//   refusée (et les sessions d'un compte déjà rattaché sont révoquées).
// - Le rôle est relu à chaque connexion : un groupe retiré retire le rôle.
// - Provisionnement à la première connexion (auth_source ldap/oidc, sans mot
//   de passe). Un compte existant du même nom n'est JAMAIS rattaché par
//   ressemblance : la connexion est refusée (« link-required ») jusqu'au
//   rattachement explicite par un administrateur (linkIdentity).
// - Un administrateur local actif reste toujours (compte de secours).

import type { Queryable } from '../utils/db'
import { revokeUserSessions } from '../utils/sessions'
import { countActiveLocalAdmins } from '../utils/users'
import { normalizeUsername, resolveRole, type ExternalRole } from './roles'
import type { ExternalIdentity } from './providers/types'
import type { ProviderRow } from './store'

export type SignInRefusal = 'no-role' | 'link-required' | 'inactive' | 'locked' | 'username-invalid'

export type SignInOutcome
  = | { ok: true, userId: number, username: string, role: ExternalRole, created: boolean, previousRole: string | null }
    | { ok: false, reason: SignInRefusal, userId?: number, username?: string }

const EMAIL_RE = /^[^@\s]+@[^@\s]+$/

function cleanEmail(v: string | null | undefined): string | null {
  return v && v.length <= 254 && EMAIL_RE.test(v) ? v : null
}

function cleanName(v: string | null | undefined): string | null {
  if (!v) return null
  // Une seule ligne, sans caractère de contrôle, bornée.
  const s = v.replace(/\p{Cc}+/gu, ' ').trim().slice(0, 128)
  return s || null
}

interface LinkedRow {
  user_id: string
  username: string
  role: string
  is_active: boolean
  locked: boolean
}

/** Connexion d'une identité externe déjà authentifiée par son fournisseur. */
export async function signInExternal(db: Queryable, provider: ProviderRow, identity: ExternalIdentity): Promise<SignInOutcome> {
  const role = resolveRole(identity.groups, provider.group_roles)
  const { rows } = await db.query<LinkedRow>(
    `SELECT u.id::text AS user_id, u.username, u.role, u.is_active,
            (u.locked_until IS NOT NULL AND u.locked_until > now()) AS locked
       FROM user_identities ui JOIN users u ON u.id = ui.user_id
      WHERE ui.provider_id = $1 AND ui.subject = $2`,
    [provider.id, identity.subject])
  const linked = rows[0]
  if (linked) {
    const userId = Number(linked.user_id)
    if (!linked.is_active) return { ok: false, reason: 'inactive', userId, username: linked.username }
    if (linked.locked) return { ok: false, reason: 'locked', userId, username: linked.username }
    if (!role) {
      await revokeUserSessions(db, userId)
      return { ok: false, reason: 'no-role', userId, username: linked.username }
    }
    await db.query(
      `UPDATE users SET role = $2, display_name = COALESCE($3, display_name), email = COALESCE($4, email),
              last_login_at = now(), failed_logins = 0, locked_until = NULL, updated_at = now()
        WHERE id = $1`,
      [userId, role, cleanName(identity.displayName), cleanEmail(identity.email)])
    await db.query('UPDATE user_identities SET last_login_at = now() WHERE provider_id = $1 AND subject = $2', [provider.id, identity.subject])
    return { ok: true, userId, username: linked.username, role, created: false, previousRole: linked.role }
  }
  if (!role) return { ok: false, reason: 'no-role' }
  const username = normalizeUsername(identity.username)
  if (!username) return { ok: false, reason: 'username-invalid' }
  const taken = await db.query<{ id: string }>('SELECT id::text FROM users WHERE username = $1', [username])
  if (taken.rows[0]) return { ok: false, reason: 'link-required', userId: Number(taken.rows[0].id), username }
  let userId: number
  try {
    const ins = await db.query<{ id: string }>(
      `INSERT INTO users (username, display_name, email, role, auth_source, password_hash, last_login_at)
       VALUES ($1, $2, $3, $4, $5, NULL, now()) RETURNING id::text`,
      [username, cleanName(identity.displayName), cleanEmail(identity.email), role, provider.kind])
    userId = Number(ins.rows[0]!.id)
  }
  catch (err) {
    // Création concurrente du même nom : jamais de rattachement implicite.
    if ((err as { code?: string }).code === '23505') return { ok: false, reason: 'link-required', username }
    throw err
  }
  await db.query(
    'INSERT INTO user_identities (user_id, provider_id, subject, last_login_at) VALUES ($1, $2, $3, now())',
    [userId, provider.id, identity.subject])
  return { ok: true, userId, username, role, created: true, previousRole: null }
}

export class LinkError extends Error {
  constructor(public readonly code: 'E_NOT_FOUND' | 'E_EXISTS' | 'E_LAST_ADMIN') {
    super(code)
  }
}

export interface IdentityRow {
  id: string
  user_id: string
  username: string
  auth_source: string
  provider_id: string
  provider_name: string
  provider_kind: string
  subject: string
  last_login_at: string | null
  created_at: string
}

const ts = (col: string, as: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS ${as}`

export async function listIdentities(db: Queryable): Promise<IdentityRow[]> {
  const { rows } = await db.query<IdentityRow>(
    `SELECT ui.id::text, ui.user_id::text, u.username, u.auth_source, ui.provider_id::text, p.name AS provider_name,
            p.kind AS provider_kind, ui.subject, ${ts('ui.last_login_at', 'last_login_at')}, ${ts('ui.created_at', 'created_at')}
       FROM user_identities ui JOIN users u ON u.id = ui.user_id JOIN auth_providers p ON p.id = ui.provider_id
      ORDER BY u.username, p.name LIMIT 5000`)
  return rows
}

/**
 * Rattachement explicite par un administrateur. Un compte local rattaché
 * devient externe : son mot de passe est effacé et ses sessions révoquées ;
 * refusé s'il est le dernier administrateur local actif.
 */
export async function linkIdentity(db: Queryable, p: { userId: number, provider: ProviderRow, subject: string }): Promise<{ id: string, converted: boolean }> {
  await db.query('LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE')
  const { rows } = await db.query<{ auth_source: string, role: string, is_active: boolean }>(
    'SELECT auth_source, role, is_active FROM users WHERE id = $1', [p.userId])
  const user = rows[0]
  if (!user) throw new LinkError('E_NOT_FOUND')
  const clash = await db.query(
    'SELECT 1 FROM user_identities WHERE provider_id = $1 AND (subject = $2 OR user_id = $3)', [p.provider.id, p.subject, p.userId])
  if (clash.rowCount) throw new LinkError('E_EXISTS')
  const converted = user.auth_source === 'local'
  if (converted && user.role === 'admin' && user.is_active && (await countActiveLocalAdmins(db, p.userId)) === 0) throw new LinkError('E_LAST_ADMIN')
  if (converted) {
    await db.query(
      `UPDATE users SET auth_source = $2, password_hash = NULL, must_change_password = false, failed_logins = 0,
              locked_until = NULL, updated_at = now() WHERE id = $1`,
      [p.userId, p.provider.kind])
    await revokeUserSessions(db, p.userId)
  }
  const ins = await db.query<{ id: string }>(
    'INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, $3) RETURNING id::text',
    [p.userId, p.provider.id, p.subject])
  return { id: ins.rows[0]!.id, converted }
}

/** Retire un rattachement ; un compte externe sans plus aucune identité est désactivé. */
export async function unlinkIdentity(db: Queryable, id: string): Promise<IdentityRow | null> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return null
  const row = (await listIdentities(db)).find(i => i.id === id) ?? null
  if (!row) return null
  await db.query('DELETE FROM user_identities WHERE id = $1', [id])
  await deactivateOrphans(db, [Number(row.user_id)])
  return row
}

/** Comptes externes sans identité restante : désactivés, sessions révoquées. */
export async function deactivateOrphans(db: Queryable, userIds?: number[]): Promise<number[]> {
  const { rows } = await db.query<{ id: string }>(
    `UPDATE users u SET is_active = false, updated_at = now()
      WHERE u.auth_source <> 'local' AND u.is_active
        AND ($1::bigint[] IS NULL OR u.id = ANY($1))
        AND NOT EXISTS (SELECT 1 FROM user_identities ui WHERE ui.user_id = u.id)
      RETURNING u.id::text`,
    [userIds ?? null])
  const ids = rows.map(r => Number(r.id))
  for (const uid of ids) await revokeUserSessions(db, uid)
  return ids
}

/** Compte externe disparu de l'annuaire : désactivé et sessions révoquées. */
export async function deactivateExternal(db: Queryable, userId: number): Promise<boolean> {
  const r = await db.query(
    `UPDATE users SET is_active = false, updated_at = now() WHERE id = $1 AND auth_source <> 'local' AND is_active`, [userId])
  await revokeUserSessions(db, userId)
  return (r.rowCount ?? 0) > 0
}
