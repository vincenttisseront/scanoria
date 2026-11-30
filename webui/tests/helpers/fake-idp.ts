// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Faux fournisseurs d'identité des tests du chantier A de la 1.0 :
// - fakeDirectory : annuaire LDAP en mémoire (connecteur de
//   server/auth/providers/ldap.ts). Il lit les filtres reçus comme un vrai
//   serveur : une valeur échappée (\2a) est littérale, une étoile nue est un
//   test de présence. Un défaut d'échappement élargirait donc la recherche ;
//   chaque filtre reçu est consigné.
// - fakeOidc : fournisseur OpenID Connect (découverte, JWKS, jeton, userinfo)
//   servi par un transport en mémoire, clés RSA générées au lancement. Il
//   vérifie PKCE et l'authentification du client comme un vrai fournisseur,
//   et permet de falsifier le jeton d'identité rendu.

import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto'
import type { LdapConnection, LdapConnector, LdapSearchOptions } from '../../server/auth/providers/ldap'

// ---------------------------------------------------------------- LDAP

export interface DirEntry {
  dn: string
  password?: string
  attrs: Record<string, string | string[] | Buffer>
  /** Groupes (DN) dont l'entrée est membre (mode « search »). */
  memberOf?: string[]
}

export interface FakeDirectory {
  connector: LdapConnector
  entries: DirEntry[]
  bindDn: string
  bindPassword: string
  filters: string[]
  binds: { dn: string, ok: boolean }[]
  /** Erreur levée par la prochaine connexion (réseau, TLS, délai). */
  failNext: (err: unknown) => void
  /** Bases qui n'existent plus (recherche → code 32, « No Such Object »). */
  missingBases: string[]
  /** Nombre de connexions ouvertes et non refermées. */
  open: () => number
}

function unescapeBytes(v: string): Buffer {
  return Buffer.from(v.replace(/\\([0-9a-f]{2})/gi, (_m, h: string) => String.fromCodePoint(Number.parseInt(h, 16))), 'latin1')
}

function unescapeValue(v: string): string {
  return unescapeBytes(v).toString('utf8')
}

function attrValues(e: DirEntry, name: string): string[] {
  const key = Object.keys(e.attrs).find(k => k.toLowerCase() === name.toLowerCase())
  if (!key) return []
  const v = e.attrs[key]!
  if (Buffer.isBuffer(v)) return [v.toString('latin1')]
  return Array.isArray(v) ? v : [v]
}

/** Assertions élémentaires (attr=valeur) du filtre ; « * » nue = présence. */
function assertions(filter: string): { attr: string, value: string, presence: boolean }[] {
  const out: { attr: string, value: string, presence: boolean }[] = []
  for (const m of filter.matchAll(/\(([A-Za-z][A-Za-z0-9-]*)(?::[0-9.]+:)?=([^()]*)\)/g)) {
    out.push({ attr: m[1]!, value: m[2]!, presence: m[2] === '*' || /(^|[^\\])\*/.test(m[2]!) })
  }
  return out
}

function matches(e: DirEntry, filter: string, ignore: string[]): boolean {
  const list = assertions(filter).filter(a => !ignore.includes(a.attr.toLowerCase()))
  // Les filtres de la console sont des OU d'égalités (et un ET avec objectClass, ignoré ici).
  return list.some((a) => {
    const values = attrValues(e, a.attr)
    if (a.presence) return values.length > 0
    const want = a.attr.toLowerCase() === 'objectguid' ? unescapeBytes(a.value).toString('latin1') : unescapeValue(a.value)
    return values.some(v => v.toLowerCase() === want.toLowerCase())
  })
}

export function fakeDirectory(opts: { bindDn?: string, bindPassword?: string } = {}): FakeDirectory {
  const dir: FakeDirectory = {
    entries: [],
    bindDn: opts.bindDn ?? 'cn=scanoria,ou=services,dc=exemple,dc=test',
    bindPassword: opts.bindPassword ?? `liaison-${randomBytes(6).toString('hex')}`,
    filters: [],
    binds: [],
    failNext: () => {},
    missingBases: [],
    open: () => 0,
    connector: () => { throw new Error('unset') },
  }
  let pending: unknown = null
  let open = 0
  dir.failNext = (err) => {
    pending = err
  }
  dir.open = () => open
  dir.connector = () => {
    if (pending) {
      const err = pending
      pending = null
      return {
        bind: async () => { throw err },
        search: async () => { throw err },
        unbind: async () => {},
      }
    }
    open++
    let closed = false
    const conn: LdapConnection = {
      bind: async (dn, password) => {
        const ok = (dn === dir.bindDn && password === dir.bindPassword)
          || dir.entries.some(e => e.dn.toLowerCase() === dn.toLowerCase() && !!e.password && e.password === password)
        dir.binds.push({ dn, ok })
        if (!ok) throw Object.assign(new Error('Invalid Credentials'), { code: 49 })
      },
      search: async (base: string, o: LdapSearchOptions) => {
        dir.filters.push(o.filter)
        if (dir.missingBases.some(b => b.toLowerCase() === base.toLowerCase())) throw Object.assign(new Error('No Such Object'), { code: 32 })
        const inBase = (e: DirEntry) => e.dn.toLowerCase() === base.toLowerCase() || e.dn.toLowerCase().endsWith(`,${base.toLowerCase()}`)
        let found: DirEntry[]
        if (o.scope === 'base') {
          found = dir.entries.filter(e => e.dn.toLowerCase() === base.toLowerCase())
          if (!found.length) throw Object.assign(new Error('No Such Object'), { code: 32 })
        }
        else if (/\((member|uniqueMember|memberUid)=/.test(o.filter)) {
          const values = assertions(o.filter).filter(a => ['member', 'uniquemember', 'memberuid'].includes(a.attr.toLowerCase())).map(a => unescapeValue(a.value).toLowerCase())
          const groups = new Set(dir.entries.filter(u => values.includes(u.dn.toLowerCase())).flatMap(u => u.memberOf ?? []))
          return { searchEntries: [...groups].filter(g => g.toLowerCase().endsWith(base.toLowerCase())).map(dn => ({ dn, cn: dn.split(',')[0]!.split('=')[1]! })), searchReferences: [] }
        }
        else found = dir.entries.filter(e => inBase(e) && matches(e, o.filter, ['objectclass']))
        if (o.sizeLimit && found.length > o.sizeLimit) throw Object.assign(new Error('Size Limit Exceeded'), { code: 4 })
        return {
          searchEntries: found.map(e => ({ dn: e.dn, ...Object.fromEntries(Object.entries(e.attrs).filter(([k]) => o.attributes.some(a => a.toLowerCase() === k.toLowerCase()))) })),
          searchReferences: ['ldaps://autre.exemple.test/dc=exemple,dc=test'],
        }
      },
      unbind: async () => {
        if (!closed) open--
        closed = true
      },
    }
    return conn
  }
  return dir
}

export function person(uid: string, over: Partial<DirEntry> & { groups?: string[], uuid?: string } = {}): DirEntry {
  const dn = over.dn ?? `uid=${uid},ou=personnes,dc=exemple,dc=test`
  return {
    dn,
    password: over.password ?? `${uid}-mot-de-passe`,
    memberOf: over.groups ?? [],
    attrs: {
      uid,
      cn: `${uid} Exemple`,
      displayName: `${uid[0]!.toUpperCase()}${uid.slice(1)} Exemple`,
      mail: `${uid}@exemple.test`,
      entryUUID: over.uuid ?? `${randomBytes(4).toString('hex')}-0000-4000-8000-${randomBytes(6).toString('hex')}`,
      objectClass: ['person', 'inetOrgPerson'],
      ...(over.groups?.length ? { memberOf: over.groups } : {}),
      ...over.attrs,
    },
  }
}

export const GROUP_ADMINS = 'cn=scanoria-admins,ou=groupes,dc=exemple,dc=test'
export const GROUP_OPS = 'cn=scanoria-ops,ou=groupes,dc=exemple,dc=test'
export const GROUP_VIEW = 'cn=scanoria-lecture,ou=groupes,dc=exemple,dc=test'

// ---------------------------------------------------------------- OIDC

export interface OidcUser {
  sub: string
  preferred_username: string
  email?: string
  name?: string
  groups?: string[]
}

export interface FakeOidc {
  issuer: string
  clientId: string
  clientSecret: string
  transport: (url: string, init: RequestInit) => Promise<Response>
  /** Simule la connexion de l'utilisateur chez le fournisseur : rend le code pour cette URL d'autorisation. */
  authorize: (authUrl: string, user: OidcUser) => { code: string, state: string, redirectUri: string }
  /** Modifie les revendications ou l'en-tête du prochain jeton (tests de falsification). */
  tamper: (fn: ((claims: Record<string, unknown>, header: Record<string, unknown>) => void) | null) => void
  /** Signature du prochain jeton par une clé hors JWKS. */
  foreignKey: (on: boolean) => void
  discovery: Record<string, unknown>
  /** Groupes absents du jeton, servis par userinfo seulement. */
  groupsInUserinfo: (on: boolean) => void
  requests: { method: string, url: string, body: string }[]
  rotateKey: () => void
}

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')

export function signJwt(header: Record<string, unknown>, claims: Record<string, unknown>, key: KeyObject): string {
  const input = `${b64(header)}.${b64(claims)}`
  return `${input}.${sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`
}

export function fakeOidc(opts: { issuer?: string, clientId?: string, clientSecret?: string } = {}): FakeOidc {
  const issuer = opts.issuer ?? 'https://idp.exemple.test/realms/entreprise'
  const clientId = opts.clientId ?? 'scanoria-console'
  const clientSecret = opts.clientSecret ?? `secret-${randomBytes(8).toString('hex')}`
  let keys = generateKeyPairSync('rsa', { modulusLength: 2048 })
  let kid = `k-${randomBytes(4).toString('hex')}`
  const foreign = generateKeyPairSync('rsa', { modulusLength: 2048 })
  let useForeign = false
  let tamperFn: ((c: Record<string, unknown>, h: Record<string, unknown>) => void) | null = null
  let userinfoOnly = false
  const codes = new Map<string, { user: OidcUser, nonce: string, challenge: string, redirectUri: string, clientId: string }>()
  const tokens = new Map<string, OidcUser>()
  const requests: FakeOidc['requests'] = []
  const discovery: Record<string, unknown> = {
    issuer,
    authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
    token_endpoint: `${issuer}/protocol/openid-connect/token`,
    jwks_uri: `${issuer}/protocol/openid-connect/certs`,
    userinfo_endpoint: `${issuer}/protocol/openid-connect/userinfo`,
    response_types_supported: ['code'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
  }
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

  const transport = async (url: string, init: RequestInit): Promise<Response> => {
    const body = typeof init.body === 'string' ? init.body : ''
    requests.push({ method: init.method ?? 'GET', url, body })
    const u = new URL(url)
    const path = `${u.origin}${u.pathname}`
    if (path === `${issuer}/.well-known/openid-configuration`) return json(200, discovery)
    if (path === discovery.jwks_uri) {
      return json(200, { keys: [{ ...keys.publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' }] })
    }
    if (path === discovery.token_endpoint && init.method === 'POST') {
      const form = new URLSearchParams(body)
      const headers = new Headers(init.headers as Record<string, string>)
      const basic = headers.get('authorization')
      let id = form.get('client_id')
      let secret = form.get('client_secret')
      if (basic?.startsWith('Basic ')) {
        const [i, s] = Buffer.from(basic.slice(6), 'base64').toString().split(':')
        id = decodeURIComponent(i!)
        secret = decodeURIComponent(s!)
      }
      if (id !== clientId || secret !== clientSecret) return json(401, { error: 'invalid_client' })
      const entry = codes.get(form.get('code') ?? '')
      if (!entry) return json(400, { error: 'invalid_grant' })
      codes.delete(form.get('code')!)
      const verifier = form.get('code_verifier') ?? ''
      if (createHash('sha256').update(verifier).digest('base64url') !== entry.challenge) return json(400, { error: 'invalid_grant', error_description: 'pkce' })
      if (form.get('redirect_uri') !== entry.redirectUri) return json(400, { error: 'invalid_grant' })
      const now = Math.floor(Date.now() / 1000)
      const claims: Record<string, unknown> = {
        iss: issuer, aud: clientId, azp: clientId, sub: entry.user.sub, iat: now, exp: now + 300, nonce: entry.nonce,
        preferred_username: entry.user.preferred_username, email: entry.user.email, name: entry.user.name,
        ...(userinfoOnly ? {} : { groups: entry.user.groups ?? [] }),
      }
      const header: Record<string, unknown> = { alg: 'RS256', kid, typ: 'JWT' }
      tamperFn?.(claims, header)
      tamperFn = null
      const idToken = signJwt(header, claims, useForeign ? foreign.privateKey : keys.privateKey)
      useForeign = false
      const access = randomBytes(24).toString('base64url')
      tokens.set(access, entry.user)
      return json(200, { id_token: idToken, access_token: access, token_type: 'Bearer', expires_in: 300 })
    }
    if (path === discovery.userinfo_endpoint) {
      const auth = new Headers(init.headers as Record<string, string>).get('authorization') ?? ''
      const user = tokens.get(auth.replace(/^Bearer /, ''))
      if (!user) return json(401, { error: 'invalid_token' })
      return json(200, { sub: user.sub, groups: user.groups ?? [] })
    }
    return json(404, { error: 'not_found' })
  }

  return {
    issuer, clientId, clientSecret, transport, discovery, requests,
    authorize: (authUrl, user) => {
      const u = new URL(authUrl)
      if (`${u.origin}${u.pathname}` !== discovery.authorization_endpoint) throw new Error(`unexpected authorization URL ${authUrl}`)
      const p = u.searchParams
      if (p.get('response_type') !== 'code' || p.get('code_challenge_method') !== 'S256') throw new Error('not a PKCE code flow')
      const code = randomBytes(16).toString('base64url')
      codes.set(code, { user, nonce: p.get('nonce')!, challenge: p.get('code_challenge')!, redirectUri: p.get('redirect_uri')!, clientId: p.get('client_id')! })
      return { code, state: p.get('state')!, redirectUri: p.get('redirect_uri')! }
    },
    tamper: (fn) => {
      tamperFn = fn
    },
    foreignKey: (on) => {
      useForeign = on
    },
    groupsInUserinfo: (on) => {
      userinfoOnly = on
    },
    rotateKey: () => {
      keys = generateKeyPairSync('rsa', { modulusLength: 2048 })
      kid = `k-${randomBytes(4).toString('hex')}`
    },
  }
}
