// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// b51-live (1.0, chantier A) : la console contre un vrai annuaire OpenLDAP
// (LDAPS, overlay memberOf, groupes groupOfNames) et un vrai fournisseur OIDC
// (Dex, adossé au même annuaire), sans aucun double de test : vrai client
// ldapts, vrai transport HTTPS, vraie politique d'adresses (adresse privée de
// la machine, jamais le bouclage). Le formulaire de connexion de Dex est
// rempli comme le ferait un navigateur. Lancé par tests/b51-live.sh, qui
// fournit les adresses, l'AC jetable et les mots de passe tirés au hasard.

import { readFileSync, writeFileSync } from 'node:fs'
import { request } from 'node:https'
import { Attribute, Change, Client as LdapClient } from 'ldapts'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { syncDirectories } from '../../server/auth/sync'
import { setConsoleUrl } from '../../server/forges/context'
import { loginLimiter } from '../../server/utils/ratelimit'

const LIVE = process.env.SCANORIA_IDP_LIVE ?? ''
const CONSOLE = 'https://analyse.exemple.test'

interface Live {
  ldap_url: string
  issuer: string
  ca_file: string
  base: string
  bind_dn: string
  bind_password: string
  root_dn: string
  root_password: string
  client_id: string
  client_secret: string
  passwords: { alice: string, bob: string, eve: string, henri: string, claire: string }
  out: string
}

describe.skipIf(!DATABASE_URL || !LIVE)('b51-live : vrai OpenLDAP (LDAPS) et vrai Dex (OIDC)', () => {
  let h: Harness
  let admin: Client
  let live: Live
  let ca = ''
  let ldapId = ''
  let oidcId = ''
  const results: Record<string, unknown> = {}

  const login = (username: string, password: string) => h.call('/api/auth/login', { method: 'POST', json: { username, password } })
  const cookieOf = (headers: Headers, name: string) => (headers.getSetCookie?.() ?? [headers.get('set-cookie') ?? ''])
    .map(c => c.split(';')[0]!).find(c => c.startsWith(`${name}=`)) ?? ''
  const lastLogin = async () => (await h.db.pool.query<{ outcome: string, details: Record<string, unknown> }>(
    `SELECT outcome, details FROM audit_log WHERE action = 'auth.login' ORDER BY id DESC LIMIT 1`)).rows[0]!
  const userRow = async (username: string) => (await h.db.pool.query<{ role: string, auth_source: string, password_hash: string | null, is_active: boolean }>(
    'SELECT role, auth_source, password_hash, is_active FROM users WHERE username = $1', [username])).rows[0]

  /** Annuaire modifié par le compte d'administration de slapd (jamais par la console). */
  async function directory<T>(fn: (c: LdapClient) => Promise<T>): Promise<T> {
    const c = new LdapClient({ url: live.ldap_url, tlsOptions: { ca, minVersion: 'TLSv1.2' }, timeout: 10_000, connectTimeout: 10_000 })
    try {
      await c.bind(live.root_dn, live.root_password)
      return await fn(c)
    }
    finally {
      await c.unbind().catch(() => {})
    }
  }
  const group = (cn: string) => `cn=${cn},ou=groupes,${live.base}`
  const person = (uid: string) => `uid=${uid},ou=personnes,${live.base}`
  const member = (op: 'add' | 'delete', cn: string, uid: string) => directory(c => c.modify(group(cn), new Change({ operation: op, modification: new Attribute({ type: 'member', values: [person(uid)] }) })))

  /**
   * Parcours navigateur chez Dex : redirections suivies (cookies gardés), formulaire
   * identifiant / mot de passe rempli. Rend l'adresse de retour vers la console, ou
   * null si Dex refuse (le formulaire revient).
   */
  /** Requête HTTPS du « navigateur » de test : AC jetable de la batterie seulement (jamais ajoutée à la confiance de la console). */
  function browse(url: URL, init: { method?: string, headers?: Record<string, string>, body?: string } = {}): Promise<{ status: number, location: string | null, cookies: string[], text: string }> {
    return new Promise((resolve, reject) => {
      const req = request(url, { method: init.method ?? 'GET', headers: init.headers, ca, timeout: 15_000 }, (res) => {
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => chunks.push(c))
        res.on('end', () => resolve({
          status: res.statusCode ?? 0,
          location: typeof res.headers.location === 'string' ? res.headers.location : null,
          cookies: res.headers['set-cookie'] ?? [],
          text: Buffer.concat(chunks).toString('utf8'),
        }))
      })
      req.on('timeout', () => req.destroy(new Error('délai dépassé')))
      req.on('error', reject)
      req.end(init.body)
    })
  }

  /**
   * Parcours navigateur chez Dex : redirections suivies (cookies gardés), formulaire
   * identifiant / mot de passe rempli. Rend l'adresse de retour vers la console, ou
   * null si Dex refuse (le formulaire revient).
   */
  async function dexLogin(start: string, username: string, password: string): Promise<URL | null> {
    const jar = new Map<string, string>()
    const keep = (cookies: string[]) => {
      for (const c of cookies) {
        const [pair] = c.split(';')
        const i = pair!.indexOf('=')
        jar.set(pair!.slice(0, i), pair!.slice(i + 1))
      }
    }
    const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
    let url = new URL(start)
    let posted = false
    for (let i = 0; i < 12; i++) {
      const res = await browse(url, { headers: { cookie: cookie() } })
      keep(res.cookies)
      if (res.status >= 300 && res.status < 400 && res.location) {
        url = new URL(res.location, url)
        if (url.origin === CONSOLE) return url
        continue
      }
      if (!/type="password"/.test(res.text)) throw new Error(`page Dex inattendue (${res.status})`)
      if (posted) return null
      const action = /<form[^>]*action="([^"]+)"/.exec(res.text)?.[1]?.replaceAll('&amp;', '&') ?? url.pathname + url.search
      const post = await browse(new URL(action, url), {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cookie': cookie() },
        body: new URLSearchParams({ login: username, password }).toString(),
      })
      keep(post.cookies)
      posted = true
      if (post.status >= 300 && post.status < 400 && post.location) {
        url = new URL(post.location, url)
        if (url.origin === CONSOLE) return url
        continue
      }
      return null
    }
    throw new Error('trop de redirections chez Dex')
  }

  async function oidcCallback(callback: URL, pending: string) {
    return h.call(`${callback.pathname}${callback.search}`, { headers: { cookie: pending } })
  }

  beforeAll(async () => {
    live = JSON.parse(readFileSync(LIVE, 'utf8')) as Live
    ca = readFileSync(live.ca_file, 'utf8')
    h = await startHarness('b51-live')
    setConsoleUrl(CONSOLE)
    admin = await h.login('root', 'admin')
  })

  afterAll(async () => {
    setConsoleUrl()
    if (live?.out) writeFileSync(live.out, JSON.stringify(results, null, 2))
    await h?.close()
  })

  const ldapBody = (patch: Record<string, unknown> = {}) => ({
    kind: 'ldap', name: 'annuaire', secret: live.bind_password,
    config: { url: live.ldap_url, ca, bind_dn: live.bind_dn, user_base: `ou=personnes,${live.base}`, group_mode: 'memberOf', ...patch },
    group_roles: [{ group: group('scanoria-admins'), role: 'admin' }, { group: group('scanoria-ops'), role: 'operator' }],
  })

  it('LDAP en clair refusé ; certificat non reconnu (sans l\'AC) refusé', async () => {
    loginLimiter.reset('192.0.2.10')
    const clear = await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: ldapBody({ url: live.ldap_url.replace(/^ldaps/, 'ldap') }) })
    expect(clear.status).toBe(400)
    const body = ldapBody()
    delete (body.config as Record<string, unknown>).ca
    const noCa = await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: { ...body, name: 'sans-ac' } })
    expect(noCa.status).toBe(201)
    const test = await h.call(`/api/system/identity/providers/${noCa.data.id}/test`, { method: 'POST', client: admin, json: { username: 'alice', password: live.passwords.alice } })
    expect(test.data).toMatchObject({ ok: false, code: 'E_IDP_TLS' })
    results.tls_refused = test.data.code
    await h.call(`/api/system/identity/providers/${noCa.data.id}`, { method: 'DELETE', client: admin })
  })

  it('annuaire réel (memberOf) : essai, injection neutralisée, activation', async () => {
    const created = await h.call('/api/system/identity/providers', { method: 'POST', client: admin, json: ldapBody() })
    expect(created.status).toBe(201)
    ldapId = created.data.id
    const t = (username: string, password: string) => h.call(`/api/system/identity/providers/${ldapId}/test`, { method: 'POST', client: admin, json: { username, password } })
    expect((await t('alice', 'faux')).data).toMatchObject({ ok: false, code: 'E_IDP_BAD_PASSWORD' })
    expect((await t('*', live.passwords.alice)).data).toMatchObject({ ok: false, code: 'E_IDP_USER_NOT_FOUND' })
    expect((await t('alice)(uid=*', live.passwords.alice)).data).toMatchObject({ ok: false, code: 'E_IDP_USER_NOT_FOUND' })
    expect((await t('eve', live.passwords.eve)).data).toMatchObject({ ok: false, code: 'E_IDP_NO_ROLE' })
    const ok = await t('alice', live.passwords.alice)
    expect(ok.data).toMatchObject({ ok: true, username: 'alice', role: 'admin' })
    results.ldap_test = ok.data
    expect((await h.call(`/api/system/identity/providers/${ldapId}/enable`, { method: 'POST', client: admin, json: { enabled: true } })).data.enabled).toBe(true)
  })

  it('connexion par l\'annuaire réel : rôle par groupe, refus sans groupe, rôle relu', async () => {
    loginLimiter.reset('192.0.2.10')
    const a = await login('alice', live.passwords.alice)
    expect(a.status).toBe(200)
    expect(await userRow('alice')).toMatchObject({ role: 'admin', auth_source: 'ldap', password_hash: null })
    expect((await login('bob', live.passwords.bob)).status).toBe(200)
    expect((await userRow('bob'))?.role).toBe('operator')
    expect((await login('eve', live.passwords.eve)).status).toBe(401)
    expect(await lastLogin()).toMatchObject({ details: { method: 'ldap', reason: 'no-role' } })
    expect(await userRow('eve')).toBeUndefined()
    expect((await login('bob', 'faux')).status).toBe(401)
    expect((await login('*', live.passwords.bob)).status).toBe(401)
    // Groupe retiré dans l'annuaire : refus à la connexion suivante.
    await member('delete', 'scanoria-ops', 'bob')
    expect((await login('bob', live.passwords.bob)).status).toBe(401)
    expect(await lastLogin()).toMatchObject({ details: { reason: 'no-role' } })
    await member('add', 'scanoria-ops', 'bob')
    expect((await login('bob', live.passwords.bob)).status).toBe(200)
    results.ldap_login = { alice: 'admin', bob: 'operator', eve: 'refused' }
  })

  it('groupes par recherche (groupOfNames) : essai réussi sans memberOf', async () => {
    const r = await h.call('/api/system/identity/providers', {
      method: 'POST', client: admin,
      json: { ...ldapBody({ group_mode: 'search', group_base: `ou=groupes,${live.base}` }), name: 'annuaire-groupes' },
    })
    const test = await h.call(`/api/system/identity/providers/${r.data.id}/test`, { method: 'POST', client: admin, json: { username: 'bob', password: live.passwords.bob } })
    expect(test.data).toMatchObject({ ok: true, role: 'operator' })
    await h.call(`/api/system/identity/providers/${r.data.id}`, { method: 'DELETE', client: admin })
  })

  it('synchronisation : compte supprimé de l\'annuaire désactivé', async () => {
    loginLimiter.reset('192.0.2.10')
    expect((await login('henri', live.passwords.henri)).status).toBe(200)
    await directory(async (c) => {
      await member('delete', 'scanoria-ops', 'henri')
      await c.del(person('henri'))
    })
    const [report] = await syncDirectories(h.db.pool)
    expect(report).toMatchObject({ provider: 'annuaire', error: null })
    expect(report!.deactivated).toBeGreaterThanOrEqual(1)
    expect((await userRow('henri'))?.is_active).toBe(false)
    results.sync = report
  })

  it('Dex réel : essai par l\'administrateur, activation, connexion complète, rejeu refusé', async () => {
    const created = await h.call('/api/system/identity/providers', {
      method: 'POST', client: admin,
      json: {
        kind: 'oidc', name: 'dex', secret: live.client_secret,
        config: { issuer: live.issuer, client_id: live.client_id, ca, scopes: ['openid', 'profile', 'email', 'groups'], display_name: 'Dex' },
        group_roles: [{ group: 'scanoria-admins', role: 'admin' }, { group: 'scanoria-ops', role: 'operator' }],
      },
    })
    expect(created.status).toBe(201)
    oidcId = created.data.id
    const test = await h.call(`/api/system/identity/providers/${oidcId}/test`, { method: 'POST', client: admin, json: {} })
    expect(test.data.ok).toBe(true)
    const authUrl = new URL(test.data.redirect)
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256')
    expect(authUrl.searchParams.get('nonce')).toBeTruthy()
    const back = await dexLogin(test.data.redirect, 'alice', live.passwords.alice)
    expect(back?.pathname).toBe('/api/auth/oidc/callback')
    const tested = await oidcCallback(back!, cookieOf(test.headers, '__Host-scanoria_oidc'))
    expect(tested.headers.get('location')).toBe(`/system/identity?tested=${oidcId}&result=ok`)
    expect((await h.call(`/api/system/identity/providers/${oidcId}/enable`, { method: 'POST', client: admin, json: { enabled: true } })).data.enabled).toBe(true)

    // Connexion réelle de claire (groupe scanoria-ops, inconnue de la console).
    const start = await h.call(`/api/auth/oidc/${oidcId}/start?next=${encodeURIComponent('/findings')}`)
    const pending = cookieOf(start.headers, '__Host-scanoria_oidc')
    expect(await dexLogin(start.headers.get('location')!, 'claire', 'faux')).toBeNull()
    const cb = await dexLogin(start.headers.get('location')!, 'claire', live.passwords.claire)
    const done = await oidcCallback(cb!, pending)
    expect(done.headers.get('location')).toBe(`/login?sso=ok&next=${encodeURIComponent('/findings')}`)
    const me = await h.call('/api/auth/session', { headers: { cookie: cookieOf(done.headers, '__Host-scanoria_session') } })
    expect(me.data.user).toMatchObject({ username: 'claire', role: 'operator' })
    expect(await userRow('claire')).toMatchObject({ auth_source: 'oidc', password_hash: null })
    expect((await oidcCallback(cb!, pending)).headers.get('location')).toBe('/login?sso=error')
    results.oidc_login = { claire: 'operator', replay: 'refused' }
  })

  it('Dex réel : sans groupe refusé, homonyme d\'un compte existant jamais rattaché', async () => {
    for (const [user, reason] of [['eve', 'no-role'], ['alice', 'link-required']] as const) {
      const start = await h.call(`/api/auth/oidc/${oidcId}/start`)
      const cb = await dexLogin(start.headers.get('location')!, user, live.passwords[user]!)
      const r = await oidcCallback(cb!, cookieOf(start.headers, '__Host-scanoria_oidc'))
      expect(r.headers.get('location')).toBe('/login?sso=denied')
      expect(await lastLogin()).toMatchObject({ outcome: 'failure', details: { method: 'oidc', reason } })
    }
    expect(await userRow('eve')).toBeUndefined()
    expect((await userRow('alice'))?.auth_source).toBe('ldap')
  })

  it('aucun mot de passe ni secret dans l\'audit, l\'API ni la base en clair', async () => {
    const secrets = [live.bind_password, live.client_secret, ...Object.values(live.passwords)]
    const audit = JSON.stringify((await h.db.pool.query('SELECT * FROM audit_log')).rows)
    const providers = JSON.stringify((await h.db.pool.query('SELECT * FROM auth_providers')).rows)
    const api = (await h.call('/api/system/identity', { client: admin })).text
    for (const s of secrets) {
      expect(audit).not.toContain(s)
      expect(providers).not.toContain(s)
      expect(api).not.toContain(s)
    }
    results.no_secret = true
  })
})
