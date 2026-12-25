// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Compte de test d'une application en ligne (1.6.7, T3) contre un vrai
// PostgreSQL 16 : chiffré, jamais rendu, réservé aux administrateurs, effacé
// avec la cible, et transmis à la seule tâche d'analyse.

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { loginBlock } from '../../server/online/account'
import { decryptSecret } from '../../server/utils/secrets'
import { scanJobSchema } from '../../server/scans/contract'

describe.skipIf(!DATABASE_URL)('compte de test (PostgreSQL)', () => {
  const PASSWORD = 'mot-de-passe-d-essai'
  const ACCOUNT = { username: 'test-portail', password: PASSWORD, login_path: '/connexion', marker: 'Déconnexion' }
  let h: Harness
  let admin: Client
  let operator: Client
  let viewer: Client
  let target: string
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)
  const put = (json: unknown, client = admin, id = target) => h.call(`/api/applications/${id}/account`, { method: 'PUT', client, json })
  const del = (client = admin) => h.call(`/api/applications/${target}/account`, { method: 'DELETE', client })
  const secrets = async () => (await q(`SELECT hint, username FROM credentials WHERE kind = 'target-login'`)).rows

  beforeAll(async () => {
    h = await startHarness('compte')
    admin = await h.login('acc-admin', 'admin')
    operator = await h.login('acc-operator', 'operator')
    viewer = await h.login('acc-viewer', 'viewer')
  }, 60_000)
  beforeEach(async () => {
    await q('DELETE FROM dast_targets')
    await q(`DELETE FROM credentials`)
    target = (await q(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, addresses, state)
      VALUES ('portail', 'https://portail.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', (SELECT min(id) FROM users), '{192.0.2.10}'::inet[], 'active') RETURNING id::text`)).rows[0].id
  })
  afterAll(async () => h?.close())

  it('enregistré par un administrateur, jamais rendu ni journalisé', async () => {
    expect((await put(ACCOUNT, operator)).status).toBe(403)
    const res = await put(ACCOUNT)
    expect(res.status).toBe(200)
    expect(res.data.account).toMatchObject({ username: 'test-portail', login_path: '/connexion', marker: 'Déconnexion' })
    for (const [client, username] of [[viewer, null], [operator, 'test-portail']] as const) {
      const page = await h.call(`/api/applications/${target}`, { client })
      expect(page.data.account.username).toBe(username)
      expect(JSON.stringify(page.data)).not.toContain(PASSWORD)
    }
    expect(await secrets()).toEqual([{ hint: '…', username: 'test-portail' }])
    const audit = JSON.stringify((await q(`SELECT details FROM audit_log WHERE action = 'dast.account.update'`)).rows)
    expect(audit).toContain('/connexion')
    expect(audit).not.toContain(PASSWORD)
  })

  it('mot de passe gardé pour le même identifiant, redemandé pour un autre, remplacé sans reste', async () => {
    const { password: _, ...same } = ACCOUNT
    expect((await put(same)).status).toBe(400)
    await put(ACCOUNT)
    expect((await put({ ...same, marker: 'Mon compte' })).status).toBe(200)
    const block = await loginBlock(h.db.pool, target, decryptSecret)
    expect(block).toEqual({ username: 'test-portail', password: PASSWORD, path: '/connexion', marker: 'Mon compte' })
    expect(scanJobSchema.shape.dast.unwrap().safeParse({ target_id: target, url: 'https://portail.exemple.test/', mode: 'passive', login: block }).success).toBe(true)
    expect((await put({ ...same, username: 'autre' })).status).toBe(400)
    expect((await put({ ...ACCOUNT, password: 'nouveau' })).status).toBe(200)
    expect((await loginBlock(h.db.pool, target, decryptSecret))?.password).toBe('nouveau')
    expect(await secrets()).toHaveLength(1)
  })

  it('saisies refusées : autre site, repère vide, application inconnue', async () => {
    for (const bad of [{ login_path: '//ailleurs.exemple.test/' }, { login_path: 'https://ailleurs.exemple.test/' }, { login_path: '/a b' }, { marker: '   ' }, { username: '' }, { password: 'abc' }, { username: 'a\nb' }, { extra: 1 }]) {
      expect((await put({ ...ACCOUNT, ...bad })).status, JSON.stringify(bad)).toBe(400)
    }
    expect((await put(ACCOUNT, admin, '6f1c2f0e-1111-4222-8333-944455556666')).status).toBe(404)
    expect(await secrets()).toEqual([])
  })

  it('retiré : mot de passe effacé, y compris avec la cible', async () => {
    expect((await del()).status).toBe(404)
    await put(ACCOUNT)
    expect((await del(operator)).status).toBe(403)
    expect((await del()).status).toBe(200)
    expect(await secrets()).toEqual([])
    expect(await loginBlock(h.db.pool, target, decryptSecret)).toBeNull()
    await put(ACCOUNT)
    await h.call(`/api/dast/targets/${target}`, { method: 'DELETE', client: admin })
    expect(await secrets()).toEqual([])
    expect((await q('SELECT 1 FROM dast_accounts')).rowCount).toBe(0)
  })
})
