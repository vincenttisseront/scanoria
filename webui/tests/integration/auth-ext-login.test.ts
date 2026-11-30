// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) contre PostgreSQL, console complète (vraies sessions, CSRF,
// middleware) : annuaire LDAP et fournisseur OIDC simulés.
// - Fournisseurs : administrateur seulement, secret jamais rendu ni audité,
//   activation seulement après un essai réussi de l'administrateur qui active,
//   configuration modifiée = désactivée jusqu'au prochain essai, un seul OIDC
//   actif.
// - Connexion LDAP par le formulaire : provisionnement, rôle relu à chaque
//   connexion, aucun rôle implicite, compte local jamais retenté ailleurs,
//   verrouillage partagé, compte disparu désactivé.
// - Connexion OIDC : parcours complet (PKCE, state, nonce, cookie à usage
//   unique), rejeu, state faux, erreur du fournisseur, refus sans groupe,
//   jamais de rattachement par ressemblance de nom.
// - Rattachement explicite, compte local de secours (jamais verrouillable),
//   synchronisation, retrait d'un fournisseur, export J8 sans secret.

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { GROUP_ADMINS, GROUP_OPS, fakeDirectory, fakeOidc, person, type FakeDirectory, type FakeOidc } from '../helpers/fake-idp'
import { setLdapConnector } from '../../server/auth/providers/ldap'
import { clearOidcCaches } from '../../server/auth/providers/oidc'
import { setIdpTransport } from '../../server/auth/net'
import { clearPending } from '../../server/auth/pending'
import { syncDirectories } from '../../server/auth/sync'
import { setConsoleUrl } from '../../server/forges/context'
import { loginLimiter } from '../../server/utils/ratelimit'
import { exportConfig } from '../../server/config/appliance'
import { createUser } from '../../server/utils/users'

const CONSOLE = 'https://analyse.exemple.test'

describe.skipIf(!DATABASE_URL)('auth-ext : identité LDAP et OIDC de la console (PostgreSQL réel)', () => {
  let h: Harness
  let dir: FakeDirectory
  let idp: FakeOidc
  let admin: Client
  let admin2: Client
  let viewer: Client
  let ldapId = ''
  let oidcId = ''
  const secrets: string[] = []

  const resetLimiter = () => {
    for (const k of ['192.0.2.10', 'unknown']) loginLimiter.reset(k)
  }
  const login = (username: string, password: string) => h.call('/api/auth/login', { method: 'POST', json: { username, password } })
  const cookieOf = (headers: Headers, name: string) => (headers.getSetCookie?.() ?? [headers.get('set-cookie') ?? ''])
    .map(c => c.split(';')[0]!).find(c => c.startsWith(`${name}=`)) ?? ''
  const userRow = async (username: string) => (await h.db.pool.query<{ id: string, role: string, auth_source: string, password_hash: string | null, is_active: boolean }>(
    'SELECT id::text, role, auth_source, password_hash, is_active FROM users WHERE username = $1', [username])).rows[0]
  const lastLogin = async () => (await h.db.pool.query<{ outcome: string, details: Record<string, unknown> }>(
    `SELECT outcome, details FROM audit_log WHERE action = 'auth.login' ORDER BY id DESC LIMIT 1`)).rows[0]!

  beforeAll(async () => {
    h = await startHarness('auth-ext')
    setConsoleUrl(CONSOLE)
    dir = fakeDirectory()
    dir.entries.push(person('alice', { groups: [GROUP_ADMINS] }), person('bob', { groups: [GROUP_OPS] }), person('eve'), person('carole', { groups: [GROUP_ADMINS] }))
    setLdapConnector(dir.connector)
    idp = fakeOidc()
    setIdpTransport(idp.transport)
    secrets.push(dir.bindPassword, idp.clientSecret)
    admin = await h.login('root', 'admin')
    admin2 = await h.login('root2', 'admin')
    viewer = await h.login('lecteur', 'viewer')
    // Compte local homonyme d'une entrée de l'annuaire : jamais retenté par LDAP.
    await createUser(h.db.pool, { username: 'carole', role: 'viewer', password: 'carole-local-password' })
  })

  afterAll(async () => {
    setLdapConnector()
    setIdpTransport()
    setConsoleUrl()
    clearOidcCaches()
    clearPending()
    await h?.close()
  })

  beforeEach(() => resetLimiter())

  it('fournisseurs : administrateur seulement, secret jamais rendu ni audité, nom unique', async () => {
    const body = {
      kind: 'ldap', name: 'annuaire', secret: dir.bindPassword,
      config: { url: 'ldaps://annuaire.exemple.test', bind_dn: dir.bindDn, user_base: 'ou=personnes,dc=exemple,dc=test' },
      group_roles: [{ group: GROUP_ADMINS, role: 'admin' }, { group: GROUP_OPS, role: 'operator' }],
    }
    expect((await h.call('/api/system/identity', { client: viewer })).status).toBe(403)
    expect((await h.call('/api/system/identity/providers', { method: 'POST', client: viewer, json: body })).status).toBe(403)
    expect((await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: { ...body, config: { ...body.config, url: `ldap${''}://annuaire.exemple.test` } } })).status).toBe(400)
    // Annuaire : un nom court de groupe correspondrait à tout groupe homonyme ; DN complet exigé.
    expect((await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: { ...body, group_roles: [{ group: 'scanoria-admins', role: 'admin' }] } })).status).toBe(400)
    const created = await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: body })
    expect(created.status).toBe(201)
    expect(created.data).toMatchObject({ kind: 'ldap', enabled: false, secret: { present: true }, identities: 0 })
    expect(created.data).not.toHaveProperty('credential_id')
    expect(created.text).not.toContain(dir.bindPassword)
    ldapId = created.data.id
    expect((await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: body })).status).toBe(409)
    const overview = await h.call('/api/system/identity', { client: admin })
    expect(overview.data).toMatchObject({ redirect_uri: `${CONSOLE}/api/auth/oidc/callback`, local_admins: 2 })
    expect(overview.text).not.toContain(dir.bindPassword)
    // Pas encore actif : la page de connexion ne l'annonce pas, l'annuaire n'est pas interrogé.
    expect((await h.call('/api/auth/providers')).data).toEqual({ ldap: false, oidc: [] })
    expect((await login('alice', 'alice-mot-de-passe')).status).toBe(401)
  })

  it('activation seulement après un essai réussi de l\'administrateur qui active', async () => {
    const enable = (c: Client) => h.call(`/api/system/identity/providers/${ldapId}/enable`, { method: 'POST', client: c, json: { enabled: true } })
    expect((await enable(admin)).data.data.code).toBe('E_IDP_NOT_TESTED')
    const bad = await h.call(`/api/system/identity/providers/${ldapId}/test`, { method: 'POST', client: admin, json: { username: 'alice', password: 'faux' } })
    expect(bad.data).toMatchObject({ ok: false, code: 'E_IDP_BAD_PASSWORD' })
    const norole = await h.call(`/api/system/identity/providers/${ldapId}/test`, { method: 'POST', client: admin, json: { username: 'eve', password: 'eve-mot-de-passe' } })
    expect(norole.data).toMatchObject({ ok: false, code: 'E_IDP_NO_ROLE' })
    expect((await enable(admin)).status).toBe(409)
    const ok = await h.call(`/api/system/identity/providers/${ldapId}/test`, { method: 'POST', client: admin, json: { username: 'alice', password: 'alice-mot-de-passe' } })
    expect(ok.data).toMatchObject({ ok: true, username: 'alice', role: 'admin', matched_groups: [GROUP_ADMINS] })
    expect(ok.text).not.toContain('alice-mot-de-passe')
    // Un autre administrateur n'active pas sur l'essai de quelqu'un d'autre.
    expect((await enable(admin2)).data.data.code).toBe('E_IDP_NOT_TESTED')
    const on = await enable(admin)
    expect(on.status).toBe(200)
    expect(on.data.enabled).toBe(true)
    expect((await h.call('/api/auth/providers')).data).toEqual({ ldap: true, oidc: [] })
    const audit = await h.db.pool.query('SELECT details FROM audit_log')
    const all = JSON.stringify(audit.rows)
    for (const s of [...secrets, 'alice-mot-de-passe', 'eve-mot-de-passe']) expect(all).not.toContain(s)
  })

  it('connexion LDAP : provisionnement sans mot de passe, rôle par groupe, refus sans groupe', async () => {
    const r = await login('alice', 'alice-mot-de-passe')
    expect(r.status).toBe(200)
    expect(r.data.csrf).toBeTruthy()
    expect(await userRow('alice')).toMatchObject({ role: 'admin', auth_source: 'ldap', password_hash: null, is_active: true })
    expect((await lastLogin()).details).toMatchObject({ method: 'ldap', provider: 'annuaire', provisioned: true })
    // Identifiant saisi en majuscules : même compte.
    expect((await login('ALICE', 'alice-mot-de-passe')).status).toBe(200)
    expect((await h.db.pool.query(`SELECT count(*)::int AS n FROM users WHERE username = 'alice'`)).rows[0].n).toBe(1)
    expect((await login('bob', 'bob-mot-de-passe')).status).toBe(200)
    expect((await userRow('bob'))?.role).toBe('operator')
    const eve = await login('eve', 'eve-mot-de-passe')
    expect(eve.status).toBe(401)
    expect(eve.data.data.code).toBe('E_INVALID_CREDENTIALS')
    expect(await userRow('eve')).toBeUndefined()
    expect(await lastLogin()).toMatchObject({ outcome: 'failure', details: { method: 'ldap', reason: 'no-role' } })
    expect((await login('personne', 'x')).status).toBe(401)
    // Compte local homonyme : le mot de passe de l'annuaire ne l'ouvre pas.
    expect((await login('carole', 'carole-mot-de-passe')).status).toBe(401)
    expect((await lastLogin()).details).toMatchObject({ method: 'local', reason: 'bad-password' })
    expect((await login('carole', 'carole-local-password')).status).toBe(200)
  })

  it('rôle relu à chaque connexion : groupe changé, groupe retiré (sessions révoquées)', async () => {
    const alice = dir.entries.find(e => e.attrs.uid === 'alice')!
    alice.attrs.memberOf = [GROUP_OPS]
    const r = await login('alice', 'alice-mot-de-passe')
    expect(r.status).toBe(200)
    expect((await userRow('alice'))?.role).toBe('operator')
    const session = { cookie: cookieOf(r.headers, '__Host-scanoria_session'), csrf: r.data.csrf as string }
    expect((await h.call('/api/auth/session', { client: session })).data.user.role).toBe('operator')
    alice.attrs.memberOf = []
    expect((await login('alice', 'alice-mot-de-passe')).status).toBe(401)
    expect((await lastLogin()).details).toMatchObject({ reason: 'no-role' })
    expect((await h.call('/api/auth/session', { client: session })).data.authenticated).toBe(false)
    alice.attrs.memberOf = [GROUP_ADMINS]
    expect((await login('alice', 'alice-mot-de-passe')).status).toBe(200)
    expect((await userRow('alice'))?.role).toBe('admin')
  })

  it('verrouillage partagé avec les comptes locaux ; mot de passe externe non modifiable', async () => {
    for (let i = 0; i < 5; i++) expect((await login('bob', 'faux')).status).toBe(401)
    expect((await lastLogin()).details).toMatchObject({ method: 'ldap', reason: 'bad-password', locked_now: true })
    const before = dir.binds.length
    expect((await login('bob', 'bob-mot-de-passe')).status).toBe(401)
    expect((await lastLogin()).details).toMatchObject({ reason: 'locked' })
    expect(dir.binds.length).toBe(before)
    const bob = await userRow('bob')
    expect((await h.call(`/api/users/${bob!.id}/password`, { method: 'POST', client: admin, json: { password: 'un-mot-de-passe-local-long' } })).data.data.code).toBe('E_EXTERNAL_ACCOUNT')
    await h.db.pool.query('UPDATE users SET locked_until = NULL WHERE id = $1', [bob!.id])
    expect((await login('bob', 'bob-mot-de-passe')).status).toBe(200)
  })

  it('annuaire injoignable : refus et erreur notée ; compte disparu refusé sans être désactivé par une connexion anonyme', async () => {
    dir.failNext(Object.assign(new Error('x'), { code: 'ECONNREFUSED' }))
    expect((await login('alice', 'alice-mot-de-passe')).status).toBe(401)
    expect((await lastLogin()).details).toMatchObject({ reason: 'unavailable' })
    expect((await h.db.pool.query('SELECT last_error FROM auth_providers WHERE id = $1', [ldapId])).rows[0].last_error).toBe('E_IDP_UNREACHABLE')
    dir.entries.push(person('parti', { groups: [GROUP_OPS] }))
    const parti = await login('parti', 'parti-mot-de-passe')
    expect(parti.status).toBe(200)
    dir.entries.splice(dir.entries.findIndex(e => e.attrs.uid === 'parti'), 1)
    const session = { cookie: cookieOf(parti.headers, '__Host-scanoria_session'), csrf: parti.data.csrf as string }
    expect((await login('parti', 'parti-mot-de-passe')).status).toBe(401)
    expect((await lastLogin()).details).toMatchObject({ reason: 'not-found' })
    // Seule la synchronisation authentifiée désactive (sinon un tiers fermerait n'importe quel compte).
    expect((await userRow('parti'))?.is_active).toBe(true)
    expect((await h.call('/api/auth/session', { client: session })).data.authenticated).toBe(true)
  })

  it('casse de l\'identifiant : même verrouillage pour un compte d\'annuaire', async () => {
    for (let i = 0; i < 5; i++) await login(i % 2 ? 'BOB' : 'Bob', 'faux')
    expect((await lastLogin()).details).toMatchObject({ locked_now: true })
    expect((await login('bob', 'bob-mot-de-passe')).status).toBe(401)
    await h.db.pool.query(`UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE username = 'bob'`)
  })

  it('configuration modifiée : fournisseur désactivé jusqu\'au prochain essai ; groupes sans nouvel essai', async () => {
    const roles = await h.call(`/api/system/identity/providers/${ldapId}`, { method: 'PATCH', client: admin, json: { group_roles: [{ group: GROUP_ADMINS, role: 'admin' }, { group: GROUP_OPS, role: 'operator' }] } })
    expect(roles.data).toMatchObject({ enabled: true, retest: false })
    expect((await h.call(`/api/system/identity/providers/${ldapId}`, { method: 'PATCH', client: admin, json: { group_roles: [{ group: 'scanoria-ops', role: 'operator' }] } })).data.data.code).toBe('E_VALIDATION')
    const bad = await h.call(`/api/system/identity/providers/${ldapId}`, { method: 'PATCH', client: admin, json: { config: { url: 'ldaps://x' } } })
    expect(bad.status).toBe(400)
    const changed = await h.call(`/api/system/identity/providers/${ldapId}`, { method: 'PATCH', client: admin, json: { config: { url: 'ldaps://annuaire.exemple.test:636', bind_dn: dir.bindDn, user_base: 'ou=personnes,dc=exemple,dc=test' } } })
    expect(changed.data).toMatchObject({ enabled: false, retest: true, last_test_at: null, unlinked: 0 })
    expect(changed.data.secret).toEqual({ present: true, hint: null })
    // Sessions des comptes du fournisseur fermées jusqu'au prochain essai.
    expect(Number((await h.db.pool.query(`SELECT count(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = 'alice' AND s.revoked_at IS NULL`)).rows[0].count)).toBe(0)
    expect((await h.call(`/api/system/identity/providers/${ldapId}`, { method: 'PATCH', client: admin, json: { secret: null } })).status).toBe(400)
    expect((await h.call(`/api/system/identity/providers/${ldapId}`, { method: 'PATCH', client: admin, json: { secret: dir.bindPassword } })).data.secret.present).toBe(true)
    expect((await login('alice', 'alice-mot-de-passe')).status).toBe(401)
    await h.call(`/api/system/identity/providers/${ldapId}/test`, { method: 'POST', client: admin, json: { username: 'alice', password: 'alice-mot-de-passe' } })
    expect((await h.call(`/api/system/identity/providers/${ldapId}/enable`, { method: 'POST', client: admin, json: { enabled: true } })).data.enabled).toBe(true)
    expect((await login('alice', 'alice-mot-de-passe')).status).toBe(200)
  })

  it('OIDC : essai par l\'administrateur chez le fournisseur, puis activation', async () => {
    const created = await h.call('/api/system/identity/providers', {
      method: 'POST', client: admin,
      json: { kind: 'oidc', name: 'sso', secret: idp.clientSecret, config: { issuer: idp.issuer, client_id: idp.clientId, display_name: 'SSO entreprise' }, group_roles: [{ group: 'scanoria-admins', role: 'admin' }, { group: 'scanoria-lecture', role: 'viewer' }] },
    })
    expect(created.status).toBe(201)
    oidcId = created.data.id
    expect(created.text).not.toContain(idp.clientSecret)
    const test = await h.call(`/api/system/identity/providers/${oidcId}/test`, { method: 'POST', client: admin, json: {} })
    expect(test.data.ok).toBe(true)
    const pending = cookieOf(test.headers, '__Host-scanoria_oidc')
    expect(pending).toBeTruthy()
    expect(test.headers.get('set-cookie')).toMatch(/SameSite=Lax/i)
    const { code, state } = idp.authorize(test.data.redirect, { sub: 'admin-sub', preferred_username: 'root', groups: ['scanoria-admins'] })
    const back = await h.call(`/api/auth/oidc/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { headers: { cookie: pending } })
    expect(back.status).toBe(302)
    expect(back.headers.get('location')).toBe(`/system/identity?tested=${oidcId}&result=ok`)
    // Essai : aucune session ouverte, aucun compte créé.
    expect(cookieOf(back.headers, '__Host-scanoria_session')).toBe('')
    expect(await h.db.pool.query(`SELECT 1 FROM user_identities WHERE subject = 'admin-sub'`).then(r => r.rowCount)).toBe(0)
    const on = await h.call(`/api/system/identity/providers/${oidcId}/enable`, { method: 'POST', client: admin, json: { enabled: true } })
    expect(on.data.enabled).toBe(true)
    expect((await h.call('/api/auth/providers')).data.oidc).toEqual([{ id: oidcId, name: 'sso', label: 'SSO entreprise' }])
  })

  it('OIDC : connexion complète, session ouverte au retour, rôle depuis les groupes', async () => {
    const start = await h.call(`/api/auth/oidc/${oidcId}/start?next=${encodeURIComponent('/projects')}`)
    expect(start.status).toBe(302)
    const pending = cookieOf(start.headers, '__Host-scanoria_oidc')
    const { code, state } = idp.authorize(start.headers.get('location')!, { sub: 'dana-sub', preferred_username: 'Dana', email: 'dana@exemple.test', name: 'Dana', groups: ['scanoria-lecture'] })
    const back = await h.call(`/api/auth/oidc/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { headers: { cookie: pending } })
    expect(back.headers.get('location')).toBe(`/login?sso=ok&next=${encodeURIComponent('/projects')}`)
    const session = cookieOf(back.headers, '__Host-scanoria_session')
    expect(session).toBeTruthy()
    const me = await h.call('/api/auth/session', { headers: { cookie: session } })
    expect(me.data.user).toMatchObject({ username: 'dana', role: 'viewer' })
    expect(await userRow('dana')).toMatchObject({ auth_source: 'oidc', password_hash: null })
    // Rejeu du même retour : refusé (parcours à usage unique).
    const replay = await h.call(`/api/auth/oidc/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { headers: { cookie: pending } })
    expect(replay.headers.get('location')).toBe('/login?sso=error')
    expect(cookieOf(replay.headers, '__Host-scanoria_session')).toBe('')
  })

  it('OIDC : state faux, cookie absent, erreur du fournisseur, sans groupe, homonyme jamais rattaché', async () => {
    const begin = async () => {
      const s = await h.call(`/api/auth/oidc/${oidcId}/start`)
      return { cookie: cookieOf(s.headers, '__Host-scanoria_oidc'), url: s.headers.get('location')! }
    }
    const back = (q: string, cookie?: string) => h.call(`/api/auth/oidc/callback?${q}`, cookie ? { headers: { cookie } } : {}).then(r => r.headers.get('location'))
    let b = await begin()
    let a = idp.authorize(b.url, { sub: 'x', preferred_username: 'x', groups: ['scanoria-admins'] })
    expect(await back(`code=${a.code}&state=autre`, b.cookie)).toBe('/login?sso=error')
    b = await begin()
    a = idp.authorize(b.url, { sub: 'x', preferred_username: 'x', groups: ['scanoria-admins'] })
    expect(await back(`code=${a.code}&state=${a.state}`)).toBe('/login?sso=error')
    b = await begin()
    expect(await back(`error=access_denied&state=${new URL(b.url).searchParams.get('state')}`, b.cookie)).toBe('/login?sso=error')
    expect((await lastLogin()).details).toMatchObject({ method: 'oidc', reason: 'E_IDP_DENIED' })
    b = await begin()
    a = idp.authorize(b.url, { sub: 'sans-groupe', preferred_username: 'frank', groups: ['autre'] })
    expect(await back(`code=${a.code}&state=${a.state}`, b.cookie)).toBe('/login?sso=denied')
    expect(await userRow('frank')).toBeUndefined()
    // « alice » existe déjà (annuaire) : jamais rattachée par ressemblance de nom.
    b = await begin()
    a = idp.authorize(b.url, { sub: 'alice-oidc', preferred_username: 'alice', groups: ['scanoria-admins'] })
    expect(await back(`code=${a.code}&state=${a.state}`, b.cookie)).toBe('/login?sso=denied')
    expect(await lastLogin()).toMatchObject({ outcome: 'failure', details: { reason: 'link-required', subject: 'alice-oidc' } })
    // Jeton falsifié : refus.
    b = await begin()
    a = idp.authorize(b.url, { sub: 'x', preferred_username: 'x', groups: ['scanoria-admins'] })
    idp.foreignKey(true)
    expect(await back(`code=${a.code}&state=${a.state}`, b.cookie)).toBe('/login?sso=error')
    expect(String((await lastLogin()).details.reason)).toMatch(/^E_IDP_TOKEN/)
    // Fournisseur inconnu : retour à la connexion.
    expect((await h.call('/api/auth/oidc/00000000-0000-4000-8000-000000000000/start')).headers.get('location')).toBe('/login?sso=error')
  })

  it('un seul fournisseur OIDC actif', async () => {
    const second = await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: { kind: 'oidc', name: 'sso2', config: { issuer: idp.issuer, client_id: 'autre' }, group_roles: [{ group: 'scanoria-admins', role: 'admin' }] } })
    const id = second.data.id
    const test = await h.call(`/api/system/identity/providers/${id}/test`, { method: 'POST', client: admin, json: {} })
    // Client public : l'échange du code échoue chez le faux fournisseur (client inconnu) → essai en échec.
    const a = idp.authorize(test.data.redirect, { sub: 'admin-sub', preferred_username: 'root', groups: ['scanoria-admins'] })
    const back = await h.call(`/api/auth/oidc/callback?code=${a.code}&state=${a.state}`, { headers: { cookie: cookieOf(test.headers, '__Host-scanoria_oidc') } })
    expect(back.headers.get('location')).toMatch(new RegExp(`^/system/identity\\?tested=${id}&result=E_IDP_TOKEN`))
    // Essai réussi simulé en base : l'index unique refuse quand même un second OIDC actif.
    await h.db.pool.query('UPDATE auth_providers SET last_test_at = now() WHERE id = $1', [id])
    await h.db.pool.query(`INSERT INTO audit_log (actor_user_id, actor_username, actor_type, action, target_type, target_id, outcome, details)
      SELECT id, username, 'user', 'identity.provider.test', 'auth-provider', $1, 'success', '{}' FROM users WHERE username = 'root'`, [id])
    expect((await h.call(`/api/system/identity/providers/${id}/enable`, { method: 'POST', client: admin, json: { enabled: true } })).data.data.code).toBe('E_IDP_OIDC_ACTIVE')
    expect((await h.call(`/api/system/identity/providers/${id}`, { method: 'DELETE', client: admin })).status).toBe(200)
  })

  it('rattachement explicite ; compte local de secours jamais verrouillable', async () => {
    const root2 = await userRow('root2')
    const root = await userRow('root')
    // root2 rattaché : devient externe (mot de passe effacé), root reste le secours local.
    const linked = await h.call('/api/system/identity/identities', { method: 'POST', client: admin, json: { user_id: Number(root2!.id), provider_id: oidcId, subject: 'admin-sub' } })
    expect(linked.status).toBe(201)
    expect(linked.data.converted).toBe(true)
    expect(await userRow('root2')).toMatchObject({ auth_source: 'oidc', password_hash: null })
    expect((await login('root2', 'root2-long-password')).status).toBe(401)
    expect((await h.call('/api/system/identity/identities', { method: 'POST', client: admin, json: { user_id: Number(root2!.id), provider_id: oidcId, subject: 'autre' } })).status).toBe(409)
    // Dernier administrateur local actif : ni rattaché, ni rétrogradé, ni désactivé, ni supprimé.
    expect((await h.call('/api/system/identity/identities', { method: 'POST', client: admin, json: { user_id: Number(root!.id), provider_id: ldapId, username: 'carole' } })).data.data.code).toBe('E_LAST_ADMIN')
    const alice = await userRow('alice')
    expect(alice?.role).toBe('admin')
    const aliceClient = { cookie: '', csrf: '' }
    const r = await login('alice', 'alice-mot-de-passe')
    aliceClient.cookie = cookieOf(r.headers, '__Host-scanoria_session')
    aliceClient.csrf = r.data.csrf
    expect((await h.call(`/api/users/${root!.id}`, { method: 'PATCH', client: aliceClient, json: { is_active: false } })).data.data.code).toBe('E_LAST_ADMIN')
    expect((await h.call(`/api/users/${root!.id}`, { method: 'PATCH', client: aliceClient, json: { role: 'viewer' } })).data.data.code).toBe('E_LAST_ADMIN')
    expect((await h.call(`/api/users/${root!.id}`, { method: 'DELETE', client: aliceClient })).data.data.code).toBe('E_LAST_ADMIN')
    // Un administrateur externe se rétrograde sans contrainte (le secours local reste).
    expect((await h.call(`/api/users/${alice!.id}`, { method: 'PATCH', client: admin, json: { role: 'operator' } })).status).toBe(200)
    // Rattachement LDAP par identifiant (sujet cherché par le compte de liaison).
    const local = await createUser(h.db.pool, { username: 'gilles', role: 'viewer', password: 'gilles-long-password' })
    dir.entries.push(person('gilles.annuaire', { groups: [GROUP_OPS] }))
    expect((await h.call('/api/system/identity/identities', { method: 'POST', client: admin, json: { user_id: Number(local.id), provider_id: ldapId, username: 'inconnu' } })).status).toBe(404)
    const byName = await h.call('/api/system/identity/identities', { method: 'POST', client: admin, json: { user_id: Number(local.id), provider_id: ldapId, username: 'gilles.annuaire' } })
    expect(byName.data.subject).toMatch(/^entryUUID:/)
    const g = await login('gilles.annuaire', 'gilles.annuaire-mot-de-passe')
    expect(g.status).toBe(200)
    const me = await h.call('/api/auth/session', { headers: { cookie: cookieOf(g.headers, '__Host-scanoria_session') } })
    expect(me.data.user).toMatchObject({ username: 'gilles', role: 'operator' })
    // Retrait du rattachement : compte externe sans identité désactivé.
    const list = await h.call('/api/system/identity', { client: admin })
    const ident = list.data.identities.find((i: { username: string }) => i.username === 'gilles')
    expect((await h.call(`/api/system/identity/identities/${ident.id}`, { method: 'DELETE', client: admin })).status).toBe(200)
    expect((await userRow('gilles'))?.is_active).toBe(false)
    expect((await h.call(`/api/system/identity/identities/${ident.id}`, { method: 'DELETE', client: admin })).status).toBe(404)
  })

  it('synchronisation quotidienne : disparu désactivé, rôle mis à jour, sans groupe = sessions révoquées', async () => {
    const bob = dir.entries.find(e => e.attrs.uid === 'bob')!
    bob.attrs.memberOf = [GROUP_ADMINS]
    dir.entries.push(person('henri', { groups: [GROUP_OPS] }))
    expect((await login('henri', 'henri-mot-de-passe')).status).toBe(200)
    dir.entries.splice(dir.entries.findIndex(e => e.attrs.uid === 'henri'), 1)
    const eveLike = dir.entries.find(e => e.attrs.uid === 'alice')!
    eveLike.attrs.memberOf = []
    const reports = await syncDirectories(h.db.pool)
    expect(reports[0]).toMatchObject({ provider: 'annuaire', deactivated: 2, roles: 1, error: null })
    expect((await userRow('henri'))?.is_active).toBe(false)
    expect((await userRow('parti'))?.is_active).toBe(false)
    expect((await userRow('bob'))?.role).toBe('admin')
    eveLike.attrs.memberOf = [GROUP_ADMINS]
    dir.failNext(Object.assign(new Error('x'), { code: 'ECONNREFUSED' }))
    expect((await syncDirectories(h.db.pool))[0]).toMatchObject({ error: 'E_IDP_UNREACHABLE', deactivated: 0 })
  })

  it('synchronisation : disparition massive suspendue, rien n\'est désactivé', async () => {
    const names = ['m1', 'm2', 'm3', 'm4', 'm5', 'm6']
    for (const n of names) {
      dir.entries.push(person(n, { groups: [GROUP_OPS] }))
      expect((await login(n, `${n}-mot-de-passe`)).status).toBe(200)
    }
    for (const n of names) dir.entries.splice(dir.entries.findIndex(e => e.attrs.uid === n), 1)
    expect((await syncDirectories(h.db.pool))[0]).toMatchObject({ error: 'E_IDP_MASS_DISAPPEARANCE', deactivated: 0 })
    for (const n of names) expect((await userRow(n))?.is_active).toBe(true)
    expect((await h.db.pool.query(`SELECT 1 FROM audit_log WHERE action = 'identity.sync.halted'`)).rowCount).toBe(1)
    // Base des utilisateurs introuvable (OU renommée) : erreur de configuration, rien n'est désactivé.
    dir.missingBases.push('ou=personnes,dc=exemple,dc=test')
    expect((await syncDirectories(h.db.pool))[0]).toMatchObject({ error: 'E_IDP_CONFIG', deactivated: 0 })
    dir.missingBases.length = 0
    for (const n of names) dir.entries.push(person(n, { groups: [GROUP_OPS] }))
  })

  it('export J8 et API : aucun secret de fournisseur, jamais', async () => {
    const { yaml } = await exportConfig(h.db.pool)
    for (const s of secrets) expect(yaml).not.toContain(s)
    const overview = await h.call('/api/system/identity', { client: admin })
    for (const s of secrets) expect(overview.text).not.toContain(s)
    const audit = JSON.stringify((await h.db.pool.query('SELECT details FROM audit_log')).rows)
    for (const s of secrets) expect(audit).not.toContain(s)
    const openapi = await h.call('/api/openapi.json')
    for (const p of ['/api/auth/providers', '/api/auth/oidc/{id}/start', '/api/auth/oidc/callback', '/api/system/identity', '/api/system/identity/providers/{id}/test']) expect(openapi.data.paths).toHaveProperty([p])
  })

  it('retrait d\'un fournisseur : identités supprimées, comptes orphelins désactivés, secret effacé', async () => {
    const cred = (await h.db.pool.query('SELECT credential_id::text FROM auth_providers WHERE id = $1', [oidcId])).rows[0].credential_id
    const r = await h.call(`/api/system/identity/providers/${oidcId}`, { method: 'DELETE', client: admin })
    expect(r.data).toMatchObject({ ok: true })
    expect(r.data.deactivated).toBeGreaterThanOrEqual(2)
    expect((await userRow('dana'))?.is_active).toBe(false)
    expect((await userRow('root2'))?.is_active).toBe(false)
    expect((await h.db.pool.query('SELECT 1 FROM credentials WHERE id = $1', [cred])).rowCount).toBe(0)
    expect((await h.call(`/api/system/identity/providers/${oidcId}`, { method: 'DELETE', client: admin })).status).toBe(404)
    const bob = await login('bob', 'bob-mot-de-passe')
    const off = await h.call(`/api/system/identity/providers/${ldapId}/enable`, { method: 'POST', client: admin, json: { enabled: false } })
    expect(off.data.enabled).toBe(false)
    // Désactivation d'urgence : sessions des comptes de l'annuaire fermées tout de suite.
    expect((await h.call('/api/auth/session', { headers: { cookie: cookieOf(bob.headers, '__Host-scanoria_session') } })).data.authenticated).toBe(false)
    expect((await h.call('/api/auth/providers')).data).toEqual({ ldap: false, oidc: [] })
  })

  it('autre émetteur OIDC : les anciens sujets ne valent plus, rattachements retirés', async () => {
    const p = await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: { kind: 'oidc', name: 'sso3', config: { issuer: idp.issuer, client_id: idp.clientId }, group_roles: [{ group: 'scanoria-lecture', role: 'viewer' }] } })
    const ivan = await createUser(h.db.pool, { username: 'ivan', role: 'viewer', password: 'ivan-long-password' })
    expect((await h.call('/api/system/identity/identities', { method: 'POST', client: admin, json: { user_id: Number(ivan.id), provider_id: p.data.id, subject: 'ivan-sub' } })).status).toBe(201)
    // Même émetteur, autre réglage : rattachement conservé.
    const same = await h.call(`/api/system/identity/providers/${p.data.id}`, { method: 'PATCH', client: admin, json: { config: { issuer: idp.issuer, client_id: idp.clientId, display_name: 'Autre libellé' } } })
    expect(same.data).toMatchObject({ retest: true, unlinked: 0, identities: 1 })
    const other = await h.call(`/api/system/identity/providers/${p.data.id}`, { method: 'PATCH', client: admin, json: { config: { issuer: 'https://autre-idp.exemple.test', client_id: idp.clientId } } })
    expect(other.data).toMatchObject({ retest: true, unlinked: 1, identities: 0 })
    expect((await userRow('ivan'))?.is_active).toBe(false)
  })
})
