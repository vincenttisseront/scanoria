// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T3 (1.6.7) : compte de test d'une application en ligne. Le mot de passe est
// chiffré ; il n'est jamais rendu, ni affiché en partie, et ne sort de la base
// que pour la tâche d'analyse, où seul le navigateur confiné le reçoit.

import { getPool, withTransaction, type Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { deleteSecret, encryptSecret, type DecryptedSecret } from '../utils/secrets'
import { UUID_V4_RE } from '#shared/schemas'
import type { TestAccount } from '#shared/online'
import { DastError, assertHumanAdmin } from '../dast/targets'

export interface TestAccountInput {
  username: string
  /** Absent : le mot de passe enregistré est gardé, pour le même identifiant seulement. */
  password?: string
  login_path: string
  marker: string
}

/** Compte principal ; un second compte viendra avec les droits par rôle (T6). */
const MAIN = 1

interface AccountRow { credential_id: string, username: string, login_path: string, marker: string, updated_at: Date }

async function rowOf(db: Queryable, targetId: string): Promise<AccountRow | null> {
  const { rows } = await db.query<AccountRow>(
    `SELECT a.credential_id::text, c.username, a.login_path, a.marker, a.updated_at
       FROM dast_accounts a JOIN credentials c ON c.id = a.credential_id
      WHERE a.target_id = $1 AND a.slot = $2`, [targetId, MAIN])
  return rows[0] ?? null
}

/** Ce que la page montre ; l'identifiant est réservé à qui peut lancer un test. */
export async function accountOf(db: Queryable, targetId: string, withUsername: boolean): Promise<TestAccount | null> {
  const r = await rowOf(db, targetId)
  return r && { username: withUsername ? r.username : null, login_path: r.login_path, marker: r.marker, updated_at: r.updated_at.toISOString() }
}

/** Compte transmis à la tâche d'analyse (contrat 1, dast.login). */
export async function loginBlock(
  db: Queryable, targetId: string, decrypt: (db: Queryable, id: string) => Promise<Pick<DecryptedSecret, 'value'>>,
): Promise<{ username: string, password: string, path: string, marker: string } | null> {
  const r = await rowOf(db, targetId)
  return r && { username: r.username, password: (await decrypt(db, r.credential_id)).value, path: r.login_path, marker: r.marker }
}

async function lockTarget(db: Queryable, id: string): Promise<{ name: string }> {
  const { rows } = UUID_V4_RE.test(id)
    ? await db.query<{ name: string }>(`SELECT name FROM dast_targets WHERE id = $1 AND state <> 'removed' FOR UPDATE`, [id])
    : { rows: [] }
  if (!rows[0]) throw new DastError('E_NOT_FOUND')
  return rows[0]
}

/** Retire les comptes d'une cible avec leurs mots de passe ; dit s'il y en avait. */
export async function dropAccounts(db: Queryable, targetId: string): Promise<boolean> {
  const { rows } = await db.query<{ credential_id: string }>('DELETE FROM dast_accounts WHERE target_id = $1 RETURNING credential_id::text', [targetId])
  for (const r of rows) await deleteSecret(db, r.credential_id)
  return rows.length > 0
}

/** Compte enregistré par une personne admin, tracé sans le mot de passe. */
export async function setAccount(targetId: string, input: TestAccountInput, actor: AuditActor): Promise<TestAccount> {
  return withTransaction(getPool(), async (db) => {
    const admin = await assertHumanAdmin(db, actor.userId)
    const target = await lockTarget(db, targetId)
    const before = await rowOf(db, targetId)
    if (!input.password && before?.username !== input.username) throw new DastError('E_VALIDATION', 'password-required')
    const credential = input.password
      ? await encryptSecret(db, { kind: 'target-login', value: input.password, username: input.username, createdBy: admin.id })
      : before!.credential_id
    await db.query(
      `INSERT INTO dast_accounts (target_id, slot, credential_id, login_path, marker, updated_by) VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (target_id, slot) DO UPDATE SET credential_id = EXCLUDED.credential_id, login_path = EXCLUDED.login_path,
         marker = EXCLUDED.marker, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [targetId, MAIN, credential, input.login_path, input.marker, admin.id])
    if (before && before.credential_id !== credential) await deleteSecret(db, before.credential_id)
    await writeAudit(db, {
      actor, action: 'dast.account.update', outcome: 'success', targetType: 'dast-target', targetId,
      details: { name: target.name, username: input.username, login_path: input.login_path, marker: input.marker, password_changed: Boolean(input.password) },
    })
    return (await accountOf(db, targetId, true))!
  })
}

export async function removeAccount(targetId: string, actor: AuditActor): Promise<void> {
  await withTransaction(getPool(), async (db) => {
    await assertHumanAdmin(db, actor.userId)
    const target = await lockTarget(db, targetId)
    if (!await dropAccounts(db, targetId)) throw new DastError('E_NOT_FOUND')
    await writeAudit(db, { actor, action: 'dast.account.remove', outcome: 'success', targetType: 'dast-target', targetId, details: { name: target.name } })
  })
}
