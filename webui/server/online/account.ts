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
import type { AccountRights, SecondAccount, TestAccount } from '#shared/online'
import { DastError, assertHumanAdmin } from '../dast/targets'

export interface TestAccountInput {
  username: string
  /** Absent : le mot de passe enregistré est gardé, pour le même identifiant seulement. */
  password?: string
  login_path: string
  marker: string
}
export interface SecondAccountInput extends TestAccountInput {
  rights: AccountRights
}

/** Compte principal, et second compte pour comparer les droits (T6). */
type Slot = 1 | 2
const MAIN = 1
const SECOND = 2

interface AccountRow { credential_id: string, username: string, login_path: string, marker: string, updated_at: Date, rights: AccountRights | null }

async function rowOf(db: Queryable, targetId: string, slot: Slot = MAIN): Promise<AccountRow | null> {
  const { rows } = await db.query<AccountRow>(
    `SELECT a.credential_id::text, c.username, a.login_path, a.marker, a.updated_at, a.rights
       FROM dast_accounts a JOIN credentials c ON c.id = a.credential_id
      WHERE a.target_id = $1 AND a.slot = $2`, [targetId, slot])
  return rows[0] ?? null
}

/** Ce que la page montre ; l'identifiant est réservé à qui peut lancer un test. */
export async function accountOf(db: Queryable, targetId: string, withUsername: boolean): Promise<TestAccount | null> {
  const r = await rowOf(db, targetId)
  return r && shown(r, withUsername)
}

export async function secondAccountOf(db: Queryable, targetId: string, withUsername: boolean): Promise<SecondAccount | null> {
  const r = await rowOf(db, targetId, SECOND)
  return r && { ...shown(r, withUsername), rights: r.rights ?? 'lower' }
}

const shown = (r: AccountRow, withUsername: boolean): TestAccount =>
  ({ username: withUsername ? r.username : null, login_path: r.login_path, marker: r.marker, updated_at: r.updated_at.toISOString() })

interface LoginBlock { username: string, password: string, path: string, marker: string }

/** Comptes transmis à la tâche d'analyse (contrat 1, dast.login et dast.login2) ; le second jamais sans le premier. */
export async function loginBlocks(
  db: Queryable, targetId: string, withSecond: boolean, decrypt: (db: Queryable, id: string) => Promise<Pick<DecryptedSecret, 'value'>>,
): Promise<{ login?: LoginBlock, login2?: LoginBlock & { rights: AccountRights } }> {
  const block = async (r: AccountRow): Promise<LoginBlock> => ({ username: r.username, password: (await decrypt(db, r.credential_id)).value, path: r.login_path, marker: r.marker })
  const main = await rowOf(db, targetId)
  if (!main) return {}
  const second = withSecond ? await rowOf(db, targetId, SECOND) : null
  return { login: await block(main), ...(second ? { login2: { ...await block(second), rights: second.rights ?? 'lower' } } : {}) }
}

async function lockTarget(db: Queryable, id: string): Promise<{ name: string }> {
  const { rows } = UUID_V4_RE.test(id)
    ? await db.query<{ name: string }>(`SELECT name FROM dast_targets WHERE id = $1 AND state <> 'removed' FOR UPDATE`, [id])
    : { rows: [] }
  if (!rows[0]) throw new DastError('E_NOT_FOUND')
  return rows[0]
}

/** Retire les comptes d'une cible avec leurs mots de passe ; dit s'il y en avait. */
export async function dropAccounts(db: Queryable, targetId: string, from: Slot = MAIN): Promise<boolean> {
  const { rows } = await db.query<{ credential_id: string }>('DELETE FROM dast_accounts WHERE target_id = $1 AND slot >= $2 RETURNING credential_id::text', [targetId, from])
  for (const r of rows) await deleteSecret(db, r.credential_id)
  return rows.length > 0
}

async function save(targetId: string, slot: Slot, input: TestAccountInput, rights: AccountRights | null, actor: AuditActor): Promise<void> {
  await withTransaction(getPool(), async (db) => {
    const admin = await assertHumanAdmin(db, actor.userId)
    const target = await lockTarget(db, targetId)
    const before = await rowOf(db, targetId, slot)
    const other = await rowOf(db, targetId, slot === MAIN ? SECOND : MAIN)
    if (slot === SECOND && !other) throw new DastError('E_VALIDATION', 'first-account-required')
    if (other?.username === input.username) throw new DastError('E_VALIDATION', 'same-account')
    if (!input.password && before?.username !== input.username) throw new DastError('E_VALIDATION', 'password-required')
    const credential = input.password
      ? await encryptSecret(db, { kind: 'target-login', value: input.password, username: input.username, createdBy: admin.id })
      : before!.credential_id
    await db.query(
      `INSERT INTO dast_accounts (target_id, slot, credential_id, login_path, marker, updated_by, rights) VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (target_id, slot) DO UPDATE SET credential_id = EXCLUDED.credential_id, login_path = EXCLUDED.login_path,
         marker = EXCLUDED.marker, updated_by = EXCLUDED.updated_by, rights = EXCLUDED.rights, updated_at = now()`,
      [targetId, slot, credential, input.login_path, input.marker, admin.id, rights])
    if (before && before.credential_id !== credential) await deleteSecret(db, before.credential_id)
    await writeAudit(db, {
      actor, action: 'dast.account.update', outcome: 'success', targetType: 'dast-target', targetId,
      details: { name: target.name, account: slot, username: input.username, login_path: input.login_path, marker: input.marker, ...(rights ? { rights } : {}), password_changed: Boolean(input.password) },
    })
  })
}

/** Compte enregistré par une personne admin, tracé sans le mot de passe. */
export async function setAccount(targetId: string, input: TestAccountInput, actor: AuditActor): Promise<TestAccount> {
  await save(targetId, MAIN, input, null, actor)
  return (await accountOf(getPool(), targetId, true))!
}

/** Second compte (T6) : seulement après le premier, et avec un autre identifiant. */
export async function setSecondAccount(targetId: string, { rights, ...input }: SecondAccountInput, actor: AuditActor): Promise<SecondAccount> {
  await save(targetId, SECOND, input, rights, actor)
  return (await secondAccountOf(getPool(), targetId, true))!
}

/** Retirer le premier compte retire aussi le second, qui ne sert à rien sans lui. */
async function remove(targetId: string, slot: Slot, actor: AuditActor): Promise<void> {
  await withTransaction(getPool(), async (db) => {
    await assertHumanAdmin(db, actor.userId)
    const target = await lockTarget(db, targetId)
    if (!await dropAccounts(db, targetId, slot)) throw new DastError('E_NOT_FOUND')
    await writeAudit(db, { actor, action: 'dast.account.remove', outcome: 'success', targetType: 'dast-target', targetId, details: { name: target.name, account: slot } })
  })
}
export const removeAccount = (targetId: string, actor: AuditActor) => remove(targetId, MAIN, actor)
export const removeSecondAccount = (targetId: string, actor: AuditActor) => remove(targetId, SECOND, actor)
