// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : fournisseurs LDAP et OIDC contre de faux fournisseurs
// (tests/helpers/fake-idp.ts).
// - LDAP : liaison du compte de service, recherche filtrée et échappée
//   (injection sans effet), deux entrées = ambigu, mot de passe vide refusé
//   avant tout envoi, vérification par une seconde connexion, groupes
//   memberOf ou recherche, sujet entryUUID / objectGUID / DN, erreurs réseau,
//   connexions toujours refermées, références jamais suivies.
// - OIDC : découverte (émetteur exact, HTTPS, PKCE S256), PKCE et nonce,
//   jeton falsifié (signature, clé étrangère, alg none, HS256), mauvais
//   émetteur, audience, azp, expiration, nonce rejoué, groupes par userinfo,
//   revendications pointées, authentification du client.

import { generateKeyPairSync } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ldapConfigSchema, oidcConfigSchema, type LdapConfig, type OidcConfig } from '../../server/auth/config'
import { IdpError } from '../../server/auth/errors'
import { idpJson, setIdpTransport } from '../../server/auth/net'
import { entrySubject, ldapAuthenticate, ldapLookup, ldapResolveSubjects, setLdapConnector, subjectFilter } from '../../server/auth/providers/ldap'
import { claimAt, clearOidcCaches, discover, oidcBegin, oidcCheck, oidcComplete, verifyIdToken } from '../../server/auth/providers/oidc'
import { getActiveOidcProvider, ldapProvider, oidcProvider } from '../../server/auth/providers'
import { GROUP_ADMINS, GROUP_OPS, fakeDirectory, fakeOidc, person, signJwt, type FakeDirectory, type FakeOidc } from '../helpers/fake-idp'

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p
    return 'ok'
  }
  catch (err) {
    return err instanceof IdpError ? err.code : `other:${(err as Error).message}`
  }
}

describe('LDAP', () => {
  let dir: FakeDirectory
  let config: LdapConfig

  beforeEach(() => {
    dir = fakeDirectory()
    dir.entries.push(person('alice', { groups: [GROUP_ADMINS] }), person('bob', { groups: [GROUP_OPS] }))
    setLdapConnector(dir.connector)
    config = ldapConfigSchema.parse({ url: 'ldaps://annuaire.exemple.test', bind_dn: dir.bindDn, user_base: 'ou=personnes,dc=exemple,dc=test' })
  })
  afterEach(() => setLdapConnector())

  it('connexion : identité, groupes memberOf, sujet entryUUID ; connexions refermées', async () => {
    const id = await ldapAuthenticate(config, dir.bindPassword, 'alice', 'alice-mot-de-passe')
    expect(id).toMatchObject({ username: 'alice', email: 'alice@exemple.test', displayName: 'Alice Exemple', groups: [GROUP_ADMINS] })
    expect(id.subject).toMatch(/^entryUUID:[0-9a-f-]{36}$/)
    expect(dir.binds.map(b => b.ok)).toEqual([true, true])
    expect(dir.binds[1]!.dn).toBe('uid=alice,ou=personnes,dc=exemple,dc=test')
    expect(dir.open()).toBe(0)
  })

  it('mauvais mot de passe, inconnu, mot de passe vide (jamais de liaison anonyme), compte de service refusé', async () => {
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', 'faux'))).toBe('E_IDP_BAD_PASSWORD')
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'personne', 'x'))).toBe('E_IDP_USER_NOT_FOUND')
    const before = dir.binds.length
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', ''))).toBe('E_IDP_BAD_PASSWORD')
    expect(dir.binds.length).toBe(before)
    expect(await code(ldapAuthenticate(config, 'mauvais', 'alice', 'alice-mot-de-passe'))).toBe('E_IDP_BIND')
    expect(await code(ldapAuthenticate(config, null, 'alice', 'alice-mot-de-passe'))).toBe('E_IDP_NO_SECRET')
    expect(dir.open()).toBe(0)
  })

  it('injection dans le filtre : valeurs échappées, la recherche ne s\'élargit pas', async () => {
    for (const evil of ['*', '*)(uid=*', 'alice)(|(uid=*', 'al*', '\\2a', 'alice\0']) {
      expect(await code(ldapAuthenticate(config, dir.bindPassword, evil, 'alice-mot-de-passe')), evil).toBe('E_IDP_USER_NOT_FOUND')
    }
    for (const f of dir.filters) expect(f).not.toMatch(/=\*\)/)
    expect(dir.filters.some(f => f.includes('\\2a\\29\\28uid=\\2a'))).toBe(true)
  })

  it('deux entrées pour un identifiant : refus (ambigu)', async () => {
    dir.entries.push(person('alice', { dn: 'uid=alice,ou=anciens,ou=personnes,dc=exemple,dc=test' }))
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', 'alice-mot-de-passe'))).toBe('E_IDP_AMBIGUOUS')
  })

  it('groupes par recherche ; objectGUID (AD) ; DN à défaut ; attribut d\'identifiant configuré', async () => {
    const guid = Buffer.from('00112233445566778899aabbccddeeff', 'hex')
    dir.entries.push({ ...person('carole', { groups: [GROUP_OPS] }), attrs: { sAMAccountName: 'Carole', cn: 'Carole', objectGUID: guid, mail: 'pas-un-courriel' } })
    const search = ldapConfigSchema.parse({ ...config, group_mode: 'search', group_base: 'ou=groupes,dc=exemple,dc=test', username_attribute: 'sAMAccountName', user_filter: '(sAMAccountName={username})' })
    const id = await ldapAuthenticate(search, dir.bindPassword, 'Carole', 'carole-mot-de-passe')
    expect(id).toMatchObject({ username: 'Carole', subject: 'objectGUID:00112233445566778899aabbccddeeff', groups: [GROUP_OPS], email: null })
    expect(entrySubject({ dn: 'UID=X,DC=Y' })).toBe('dn:uid=x,dc=y')
    expect(subjectFilter('objectGUID:00112233445566778899aabbccddeeff')!.filter).toBe('(objectGUID=\\00\\11\\22\\33\\44\\55\\66\\77\\88\\99\\aa\\bb\\cc\\dd\\ee\\ff)')
    expect(subjectFilter('objectGUID:zz')).toBeNull()
    expect(subjectFilter('autre:x')).toBeNull()
  })

  it('erreurs réseau et TLS : codes stables, aucun texte libre', async () => {
    dir.failNext(Object.assign(new Error('certificate has expired'), { code: 'CERT_HAS_EXPIRED' }))
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', 'x'))).toBe('E_IDP_TLS')
    dir.failNext(new Error('BindRequest: Operation timed out'))
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', 'x'))).toBe('E_IDP_TIMEOUT')
    dir.failNext(Object.assign(new Error('x'), { code: 'ECONNREFUSED' }))
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', 'x'))).toBe('E_IDP_UNREACHABLE')
    dir.failNext(Object.assign(new Error('x'), { code: 3 }))
    expect(await code(ldapAuthenticate(config, dir.bindPassword, 'alice', 'x'))).toBe('E_IDP_TIMEOUT')
    dir.failNext(Object.assign(new Error('x'), { code: 53 }))
    const e = await ldapAuthenticate(config, dir.bindPassword, 'alice', 'x').catch(err => err as IdpError)
    expect(e).toMatchObject({ code: 'E_IDP_RESPONSE', detail: 'LDAP_53' })
    expect(await code(ldapAuthenticate({ ...config, url: 'ldaps://' }, dir.bindPassword, 'alice', 'x'))).toBe('E_IDP_URL')
  })

  it('recherche sans mot de passe (rattachement) et relecture par sujet (synchronisation)', async () => {
    const found = await ldapLookup(config, dir.bindPassword, 'bob')
    expect(found?.groups).toEqual([GROUP_OPS])
    expect(await ldapLookup(config, dir.bindPassword, 'personne')).toBeNull()
    const alice = await ldapAuthenticate(config, dir.bindPassword, 'alice', 'alice-mot-de-passe')
    const res = await ldapResolveSubjects(config, dir.bindPassword, [alice.subject, 'entryUUID:00000000-0000-4000-8000-000000000000', 'dn:uid=bob,ou=personnes,dc=exemple,dc=test', 'dn:uid=parti,dc=exemple,dc=test', 'inconnu:x'])
    expect(res.get(alice.subject)?.username).toBe('alice')
    expect(res.get('entryUUID:00000000-0000-4000-8000-000000000000')).toBeNull()
    expect(res.get('dn:uid=bob,ou=personnes,dc=exemple,dc=test')?.username).toBe('bob')
    expect(res.get('dn:uid=parti,dc=exemple,dc=test')).toBeNull()
    expect(res.has('inconnu:x')).toBe(false)
    dir.failNext(Object.assign(new Error('x'), { code: 'ECONNREFUSED' }))
    expect(await code(ldapResolveSubjects(config, dir.bindPassword, [alice.subject]))).toBe('E_IDP_UNREACHABLE')
  })

  it('interface du contrat 55 : test exige identifiant et mot de passe', async () => {
    expect(await code(ldapProvider.test(config, { secret: dir.bindPassword }, {}))).toBe('E_IDP_BAD_PASSWORD')
    expect((await ldapProvider.test(config, { secret: dir.bindPassword }, { username: 'bob', password: 'bob-mot-de-passe' }))?.username).toBe('bob')
    expect((await ldapProvider.authenticate!(config, { secret: dir.bindPassword }, 'bob', 'bob-mot-de-passe')).username).toBe('bob')
    expect(() => ldapProvider.parse({})).toThrow()
  })
})

describe('OIDC', () => {
  let idp: FakeOidc
  let config: OidcConfig
  const redirect = 'https://analyse.exemple.test/api/auth/oidc/callback'
  const user = { sub: 'u-1', preferred_username: 'Dana', email: 'dana@exemple.test', name: 'Dana Exemple', groups: ['scanoria-admins'] }

  beforeEach(() => {
    clearOidcCaches()
    idp = fakeOidc()
    setIdpTransport(idp.transport)
    config = oidcConfigSchema.parse({ issuer: idp.issuer, client_id: idp.clientId })
  })
  afterEach(() => setIdpTransport())

  async function login(over: Partial<typeof user> = {}, cfg = config, secret: string | null = idp.clientSecret) {
    const b = await oidcBegin(cfg, redirect)
    const { code: c, state } = idp.authorize(b.url, { ...user, ...over })
    expect(state).toBe(b.state)
    return oidcComplete(cfg, secret, { code: c, state, nonce: b.nonce, verifier: b.verifier, redirectUri: redirect })
  }

  it('parcours complet : PKCE S256, state et nonce aléatoires, identité et groupes', async () => {
    const b = await oidcBegin(config, redirect)
    const u = new URL(b.url)
    expect(u.searchParams.get('scope')).toBe('openid profile email')
    expect(u.searchParams.get('code_challenge')).not.toBe(b.verifier)
    expect(b.state).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect((await oidcBegin(config, redirect)).state).not.toBe(b.state)
    const id = await login()
    expect(id).toEqual({ subject: 'u-1', username: 'Dana', email: 'dana@exemple.test', displayName: 'Dana Exemple', groups: ['scanoria-admins'] })
    // Le secret client part dans l'en-tête Basic, jamais dans l'URL.
    const tokenReq = idp.requests.find(r => r.method === 'POST')!
    expect(tokenReq.url).not.toContain(idp.clientSecret)
    expect(tokenReq.body).not.toContain(idp.clientSecret)
  })

  it('client_secret_post seulement, et client public sans secret', async () => {
    idp.discovery.token_endpoint_auth_methods_supported = ['client_secret_post']
    expect((await login()).subject).toBe('u-1')
    expect(idp.requests.find(r => r.method === 'POST')!.body).toContain('client_secret=')
    clearOidcCaches()
    expect(await code(login({}, config, null))).toBe('E_IDP_TOKEN')
  })

  it('groupes par userinfo, revendications pointées, identifiant de repli', async () => {
    idp.groupsInUserinfo(true)
    expect((await login()).groups).toEqual(['scanoria-admins'])
    idp.groupsInUserinfo(false)
    const nested = oidcConfigSchema.parse({ ...config, groups_claim: 'realm_access.roles', username_claim: 'upn' })
    idp.tamper((c) => {
      c.realm_access = { roles: ['a', 7, 'b'] }
      delete c.email
    })
    const id = await login({}, nested)
    expect(id.groups).toEqual(['a', 'b'])
    expect(id.username).toBe('u-1')
    expect(claimAt({ a: [1] }, 'a.b')).toBeUndefined()
  })

  it('jetons falsifiés ou hors contexte refusés', async () => {
    const cases: [string, (c: Record<string, unknown>, h: Record<string, unknown>) => void][] = [
      ['issuer', (c) => { c.iss = 'https://autre.exemple.test' }],
      ['audience', (c) => { c.aud = 'autre-client' }],
      ['azp', (c) => {
        c.aud = [idp.clientId, 'autre']
        c.azp = 'autre'
      }],
      ['expired', (c) => {
        c.exp = Math.floor(Date.now() / 1000) - 3600
        c.iat = c.exp as number - 60
      }],
      ['nonce', (c) => { c.nonce = 'rejoue' }],
      ['no-nonce', (c) => { delete c.nonce }],
      ['sub', (c) => { c.sub = '' }],
      ['alg-none', (_c, h) => { h.alg = 'none' }],
      ['alg-hs256', (_c, h) => { h.alg = 'HS256' }],
      ['kid', (_c, h) => { h.kid = 'inconnu' }],
      ['jwk-embarquee', (_c, h) => { h.jwk = { kty: 'RSA' } }],
    ]
    for (const [name, fn] of cases) {
      idp.tamper(fn)
      expect(await code(login()), name).toMatch(/^E_IDP_(TOKEN|NONCE|SUBJECT)$/)
    }
    idp.foreignKey(true)
    expect(await code(login())).toBe('E_IDP_TOKEN')
  })

  it('code rejoué, verifier faux, redirection différente : refus du fournisseur', async () => {
    const b = await oidcBegin(config, redirect)
    const { code: c } = idp.authorize(b.url, user)
    expect(await code(oidcComplete(config, idp.clientSecret, { code: c, state: b.state, nonce: b.nonce, verifier: 'x'.repeat(43), redirectUri: redirect }))).toBe('E_IDP_TOKEN')
    expect(await code(oidcComplete(config, idp.clientSecret, { code: c, state: b.state, nonce: b.nonce, verifier: b.verifier, redirectUri: redirect }))).toBe('E_IDP_TOKEN')
    expect(await code(oidcComplete(config, idp.clientSecret, { code: 'a b', state: b.state, nonce: b.nonce, verifier: b.verifier, redirectUri: redirect }))).toBe('E_IDP_STATE')
  })

  it('rotation des clés : JWKS relu sur un kid inconnu', async () => {
    expect((await login()).subject).toBe('u-1')
    idp.rotateKey()
    // Cache récent (moins d'une minute) : pas de relecture immédiate.
    expect(await code(login())).toBe('E_IDP_TOKEN')
    const doc = await discover(config)
    const keys = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const raw = signJwt({ alg: 'RS256', kid: 'x' }, { iss: idp.issuer, aud: idp.clientId, sub: 's', exp: Math.floor(Date.now() / 1000) + 60, nonce: 'n' }, keys.privateKey)
    expect(await code(verifyIdToken(config, doc, raw, 'n', Date.now() + 120_000))).toBe('E_IDP_TOKEN')
  })

  it('découverte : émetteur différent, HTTP, sans PKCE S256, sans flux code, illisible', async () => {
    const variants: [string, () => void][] = [
      ['ISSUER_MISMATCH', () => { idp.discovery.issuer = 'https://autre.exemple.test' }],
      ['ENDPOINTS', () => { idp.discovery.token_endpoint = `http${''}://idp.exemple.test/token` }],
      ['NO_PKCE_S256', () => { idp.discovery.code_challenge_methods_supported = ['plain'] }],
      ['NO_CODE_FLOW', () => { idp.discovery.response_types_supported = ['id_token'] }],
    ]
    for (const [detail, mutate] of variants) {
      clearOidcCaches()
      const saved = { ...idp.discovery }
      mutate()
      const e = await discover(config).catch(err => err as IdpError)
      expect(e, detail).toMatchObject({ code: 'E_IDP_DISCOVERY', detail })
      Object.assign(idp.discovery, saved)
    }
    clearOidcCaches()
    idp.discovery.issuer = `${idp.issuer}/`
    expect((await discover(config)).issuer).toBe(`${idp.issuer}/`)
    clearOidcCaches()
    const missing = oidcConfigSchema.parse({ issuer: 'https://idp.exemple.test/absent', client_id: 'c' })
    expect(await code(discover(missing))).toBe('E_IDP_DISCOVERY')
    setIdpTransport(async (url, init) => (url.includes('/certs') ? new Response('{}', { status: 404 }) : idp.transport(url, init)))
    expect(await code(oidcCheck(config))).toBe('E_IDP_DISCOVERY')
  })

  it('transport : JSON objet, taille bornée, aucune redirection, HTTPS seulement', async () => {
    setIdpTransport(async (url) => {
      if (url.endsWith('/redir')) return new Response(null, { status: 302, headers: { location: 'https://ailleurs.exemple.test' } })
      if (url.endsWith('/big')) return new Response('x'.repeat(300_000), { status: 200 })
      if (url.endsWith('/declared')) return new Response('{}', { status: 200, headers: { 'content-length': '999999999' } })
      if (url.endsWith('/array')) return new Response('[1]', { status: 200 })
      if (url.endsWith('/text')) return new Response('pas du json', { status: 200 })
      throw Object.assign(new Error('x'), { code: 'ENOTFOUND' })
    })
    expect(await code(idpJson('https://idp.exemple.test/redir'))).toBe('E_IDP_RESPONSE')
    expect(await code(idpJson('https://idp.exemple.test/big'))).toBe('E_IDP_TOO_LARGE')
    expect(await code(idpJson('https://idp.exemple.test/declared'))).toBe('E_IDP_TOO_LARGE')
    expect(await code(idpJson('https://idp.exemple.test/array'))).toBe('E_IDP_RESPONSE')
    expect(await code(idpJson('https://idp.exemple.test/text'))).toBe('E_IDP_RESPONSE')
    expect(await code(idpJson('https://idp.exemple.test/absent'))).toBe('E_IDP_UNREACHABLE')
    expect(await code(idpJson(`http${''}://idp.exemple.test/`))).toBe('E_IDP_URL')
    expect(await code(idpJson('https://u:p@idp.exemple.test/'))).toBe('E_IDP_URL')
    expect(await code(idpJson('pas une url'))).toBe('E_IDP_URL')
  })

  it('contrat 55 : test (découverte et clés), begin/complete, fournisseur OIDC actif sans secret', async () => {
    expect(await oidcProvider.test(config, { secret: null }, {})).toBeNull()
    const b = await oidcProvider.begin!(config, redirect)
    const { code: c } = idp.authorize(b.url, user)
    expect((await oidcProvider.complete!(config, { secret: idp.clientSecret }, { code: c, state: b.state, nonce: b.nonce, verifier: b.verifier, redirectUri: redirect })).subject).toBe('u-1')
    const rows = [{ id: 'p1', name: 'sso', config: { issuer: idp.issuer, client_id: 'c', ca: undefined }, credential_id: 'cred', group_roles: [{ group: 'g', role: 'admin' }] }]
    const db = { query: async () => ({ rows, rowCount: rows.length }) }
    expect(await getActiveOidcProvider(db as never)).toEqual({
      id: 'p1', name: 'sso', issuer: idp.issuer, clientId: 'c', credentialId: 'cred', groupsClaim: 'groups', scopes: ['openid', 'profile', 'email'], ca: null, groupRoles: [{ group: 'g', role: 'admin' }],
    })
    rows[0]!.config = { issuer: 'invalide' } as never
    expect(await getActiveOidcProvider(db as never)).toBeNull()
    rows.length = 0
    expect(await getActiveOidcProvider(db as never)).toBeNull()
  })
})
