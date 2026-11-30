// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A, contrat 55) : annuaire LDAP ou Active Directory, en LDAPS
// seulement (jamais de LDAP en clair ni de STARTTLS).
// 1. Connexion TLS, certificat vérifié (AC propre facultative), TLS 1.2 au
//    moins, résolution contrôlée (aucune adresse de bouclage ni lien local),
//    délais par opération, au plus 4 Mio reçus par connexion.
// 2. Liaison par le compte de service (« ldap-bind »), recherche de
//    l'utilisateur par un filtre où l'identifiant est échappé (RFC 4515),
//    deux entrées au plus : zéro → inconnu, deux → ambigu (refus).
// 3. Vérification du mot de passe par une liaison de l'utilisateur sur une
//    seconde connexion : mot de passe vide refusé avant tout envoi (une
//    liaison sans mot de passe est « non authentifiée » et réussirait).
// 4. Groupes : attribut memberOf de l'entrée, ou recherche (member={dn}…).
// Les références (referrals) ne sont jamais suivies. Sujet stable :
// entryUUID (OpenLDAP), objectGUID (AD), sinon le DN.

import { isIP } from 'node:net'
import { connect as tlsConnect, type ConnectionOptions, type TLSSocket } from 'node:tls'
import { Client, type Entry } from 'ldapts'
import type { LdapConfig } from '../config'
import { parseLdapsUrl } from '../config'
import { IdpError, classifyNetworkError } from '../errors'
import { buildFilter, escapeFilterValue } from '../ldap-filter'
import { idpLookup } from '../net'
import type { ExternalIdentity } from './types'

/** Octets reçus au plus par connexion : une réponse démesurée coupe la connexion. */
export const MAX_LDAP_BYTES = 4 * 1024 * 1024
export const MAX_GROUPS = 1000

export interface LdapSearchOptions {
  scope: 'base' | 'sub'
  filter: string
  attributes: string[]
  sizeLimit: number
  timeLimit: number
  explicitBufferAttributes?: string[]
}

/** Sous-ensemble du client LDAP utilisé ici (remplacé par un faux annuaire en test). */
export interface LdapConnection {
  bind: (dn: string, password: string) => Promise<void>
  search: (base: string, opts: LdapSearchOptions) => Promise<{ searchEntries: Entry[], searchReferences: string[] }>
  unbind: () => Promise<void>
}

export interface LdapConnectOptions {
  url: string
  host: string
  port: number
  ca?: string
  timeoutMs: number
}

export type LdapConnector = (opts: LdapConnectOptions) => LdapConnection

function defaultConnector(opts: LdapConnectOptions): LdapConnection {
  const tlsOptions: ConnectionOptions = {
    rejectUnauthorized: true,
    minVersion: 'TLSv1.2',
    lookup: idpLookup() as never,
    ...(isIP(opts.host) ? {} : { servername: opts.host }),
    ...(opts.ca ? { ca: opts.ca } : {}),
  }
  const createSecureConnection = ((port: number, host: string, options: ConnectionOptions): TLSSocket => {
    const socket = tlsConnect(port, host, options)
    let received = 0
    socket.on('data', (chunk: Buffer) => {
      received += chunk.length
      if (received > MAX_LDAP_BYTES) socket.destroy(new IdpError('E_IDP_TOO_LARGE'))
    })
    return socket
  }) as unknown as typeof tlsConnect
  const client = new Client({
    url: `ldaps://${isIP(opts.host) === 6 ? `[${opts.host}]` : opts.host}:${opts.port}`,
    timeout: opts.timeoutMs,
    connectTimeout: opts.timeoutMs,
    tlsOptions,
    strictDN: true,
    createSecureConnection,
  })
  return {
    bind: (dn, password) => client.bind(dn, password),
    search: (base, o) => client.search(base, { ...o, derefAliases: 'never', paged: false }),
    unbind: () => client.unbind(),
  }
}

let connector: LdapConnector = defaultConnector

/** Tests seulement : faux annuaire. Sans argument, rétablit le client LDAPS. */
export function setLdapConnector(fn?: LdapConnector): void {
  connector = fn ?? defaultConnector
}

/** Erreur du client LDAP → code stable (49 : identifiants refusés). */
function ldapError(err: unknown, onInvalidCredentials: 'E_IDP_BIND' | 'E_IDP_BAD_PASSWORD'): IdpError {
  if (err instanceof IdpError) return err
  const e = err as { code?: unknown, message?: unknown }
  if (typeof e?.code === 'number') {
    if (e.code === 49) return new IdpError(onInvalidCredentials)
    if (e.code === 3) return new IdpError('E_IDP_TIMEOUT')
    if (e.code === 4) return new IdpError('E_IDP_TOO_LARGE')
    return new IdpError('E_IDP_RESPONSE', `LDAP_${e.code}`)
  }
  if (typeof e?.message === 'string' && /time(d)? ?out/i.test(e.message)) return new IdpError('E_IDP_TIMEOUT')
  return classifyNetworkError(err)
}

function first(entry: Entry, attr: string | undefined): string | null {
  if (!attr) return null
  const key = Object.keys(entry).find(k => k.toLowerCase() === attr.toLowerCase())
  if (!key) return null
  const v = entry[key]
  const one = Array.isArray(v) ? v[0] : v
  if (one === undefined) return null
  const s = Buffer.isBuffer(one) ? one.toString('utf8') : String(one)
  return s.length > 0 && s.length <= 1024 ? s : null
}

function all(entry: Entry, attr: string): string[] {
  const key = Object.keys(entry).find(k => k.toLowerCase() === attr.toLowerCase())
  if (!key) return []
  const v = entry[key]
  const list = Array.isArray(v) ? v : [v]
  return list
    .slice(0, MAX_GROUPS)
    .map(x => (Buffer.isBuffer(x) ? x.toString('utf8') : String(x)))
    .filter(x => x.length > 0 && x.length <= 1024)
}

/** Sujet stable d'une entrée, préfixé par sa nature (relu par la synchronisation). */
export function entrySubject(entry: Entry): string {
  const uuid = first(entry, 'entryUUID')
  if (uuid && /^[0-9a-f-]{36}$/i.test(uuid)) return `entryUUID:${uuid.toLowerCase()}`
  const guidKey = Object.keys(entry).find(k => k.toLowerCase() === 'objectguid')
  const guid = guidKey ? entry[guidKey] : undefined
  const raw = Array.isArray(guid) ? guid[0] : guid
  if (Buffer.isBuffer(raw) && raw.length === 16) return `objectGUID:${raw.toString('hex')}`
  // Jamais tronqué : un sujet tronqué ne retrouverait plus l'entrée.
  const dn = `dn:${entry.dn.toLowerCase()}`
  if (dn.length > 512) throw new IdpError('E_IDP_SUBJECT', 'DN_TOO_LONG')
  return dn
}

/** Filtre de recherche d'une entrée par son sujet. */
export function subjectFilter(subject: string): { base: string | null, filter: string } | null {
  if (subject.startsWith('entryUUID:')) return { base: null, filter: `(entryUUID=${escapeFilterValue(subject.slice(10))})` }
  if (subject.startsWith('objectGUID:') && /^[0-9a-f]{32}$/.test(subject.slice(11))) {
    return { base: null, filter: `(objectGUID=${escapeFilterValue(Buffer.from(subject.slice(11), 'hex'))})` }
  }
  if (subject.startsWith('dn:')) return { base: subject.slice(3), filter: '(objectClass=*)' }
  return null
}

const USER_ATTRS = ['uid', 'sAMAccountName', 'cn', 'entryUUID', 'objectGUID', 'memberOf']

function userAttributes(config: LdapConfig): string[] {
  const attrs = new Set([...USER_ATTRS, config.name_attribute, config.email_attribute])
  if (config.username_attribute) attrs.add(config.username_attribute)
  return [...attrs]
}

async function safeUnbind(conn: LdapConnection): Promise<void> {
  await conn.unbind().catch(() => {})
}

function endpoint(config: LdapConfig): LdapConnectOptions {
  const u = parseLdapsUrl(config.url)
  if (!u) throw new IdpError('E_IDP_URL')
  return { url: config.url, host: u.host, port: u.port, ca: config.ca, timeoutMs: config.timeout_s * 1000 }
}

/** Connexion liée par le compte de service. */
async function serviceConnection(config: LdapConfig, bindPassword: string | null): Promise<LdapConnection> {
  if (!bindPassword) throw new IdpError('E_IDP_NO_SECRET')
  const conn = connector(endpoint(config))
  try {
    await conn.bind(config.bind_dn, bindPassword)
  }
  catch (err) {
    await safeUnbind(conn)
    throw ldapError(err, 'E_IDP_BIND')
  }
  return conn
}

async function findUser(conn: LdapConnection, config: LdapConfig, username: string): Promise<Entry | null> {
  let res
  try {
    res = await conn.search(config.user_base, {
      scope: 'sub',
      filter: buildFilter(config.user_filter, { username }),
      attributes: userAttributes(config),
      sizeLimit: 2,
      timeLimit: config.timeout_s,
      explicitBufferAttributes: ['objectGUID'],
    })
  }
  catch (err) {
    // Taille dépassée (4) : plus d'une entrée correspond.
    if ((err as { code?: unknown })?.code === 4) throw new IdpError('E_IDP_AMBIGUOUS')
    throw ldapError(err, 'E_IDP_BIND')
  }
  const entries = res.searchEntries.filter(e => typeof e.dn === 'string' && e.dn.length > 0)
  if (entries.length > 1) throw new IdpError('E_IDP_AMBIGUOUS')
  return entries[0] ?? null
}

async function groupsOf(conn: LdapConnection, config: LdapConfig, entry: Entry, username: string): Promise<string[]> {
  if (config.group_mode === 'memberOf') return all(entry, 'memberOf')
  let res
  try {
    res = await conn.search(config.group_base!, {
      scope: 'sub',
      filter: buildFilter(config.group_filter, { dn: entry.dn, username }),
      attributes: ['cn'],
      sizeLimit: MAX_GROUPS,
      timeLimit: config.timeout_s,
    })
  }
  catch (err) {
    throw ldapError(err, 'E_IDP_BIND')
  }
  return res.searchEntries.map(e => e.dn).filter(dn => typeof dn === 'string' && dn.length > 0 && dn.length <= 1024).slice(0, MAX_GROUPS)
}

function identityOf(config: LdapConfig, entry: Entry, typed: string, groups: string[]): ExternalIdentity {
  const username = first(entry, config.username_attribute) ?? first(entry, 'uid') ?? first(entry, 'sAMAccountName') ?? first(entry, 'cn') ?? typed
  const email = first(entry, config.email_attribute)
  return {
    subject: entrySubject(entry),
    username,
    email: email && /^[^@\s]{1,128}@[^@\s]{1,125}$/.test(email) ? email : null,
    displayName: first(entry, config.name_attribute) ?? first(entry, 'cn'),
    groups,
  }
}

/** Vérifie le mot de passe sur une connexion distincte (liaison de l'utilisateur). */
async function verifyPassword(config: LdapConfig, dn: string, password: string): Promise<void> {
  if (!password) throw new IdpError('E_IDP_BAD_PASSWORD')
  const conn = connector(endpoint(config))
  try {
    await conn.bind(dn, password)
  }
  catch (err) {
    throw ldapError(err, 'E_IDP_BAD_PASSWORD')
  }
  finally {
    await safeUnbind(conn)
  }
}

/**
 * Contrat 55 : authentifie un identifiant et un mot de passe auprès de
 * l'annuaire. E_IDP_USER_NOT_FOUND si l'annuaire ne connaît pas
 * l'identifiant (le fournisseur suivant peut alors être essayé).
 */
export async function ldapAuthenticate(config: LdapConfig, bindPassword: string | null, username: string, password: string): Promise<ExternalIdentity> {
  if (!username || !password) throw new IdpError('E_IDP_BAD_PASSWORD')
  const conn = await serviceConnection(config, bindPassword)
  try {
    const entry = await findUser(conn, config, username)
    if (!entry) throw new IdpError('E_IDP_USER_NOT_FOUND')
    await verifyPassword(config, entry.dn, password)
    return identityOf(config, entry, username, await groupsOf(conn, config, entry, username))
  }
  finally {
    await safeUnbind(conn)
  }
}

/** Recherche d'une identité sans mot de passe (rattachement par un administrateur). */
export async function ldapLookup(config: LdapConfig, bindPassword: string | null, username: string): Promise<ExternalIdentity | null> {
  const conn = await serviceConnection(config, bindPassword)
  try {
    const entry = await findUser(conn, config, username)
    return entry ? identityOf(config, entry, username, await groupsOf(conn, config, entry, username)) : null
  }
  finally {
    await safeUnbind(conn)
  }
}

/**
 * Synchronisation : relit des sujets connus. Rend, pour chacun, l'identité
 * (groupes à jour) ou null si l'entrée a disparu de l'annuaire. Une erreur de
 * connexion lève : rien n'est alors désactivé.
 */
export async function ldapResolveSubjects(config: LdapConfig, bindPassword: string | null, subjects: string[]): Promise<Map<string, ExternalIdentity | null>> {
  const out = new Map<string, ExternalIdentity | null>()
  const conn = await serviceConnection(config, bindPassword)
  try {
    for (const subject of subjects) {
      const f = subjectFilter(subject)
      if (!f) continue
      let entries: Entry[] = []
      try {
        const res = await conn.search(f.base ?? config.user_base, {
          scope: f.base ? 'base' : 'sub', filter: f.filter, attributes: userAttributes(config), sizeLimit: 2,
          timeLimit: config.timeout_s, explicitBufferAttributes: ['objectGUID'],
        })
        entries = res.searchEntries
      }
      catch (err) {
        // 32 : l'objet de base (DN) n'existe plus ; 4 : plusieurs entrées (ignoré, rien n'est désactivé).
        const code = (err as { code?: unknown })?.code
        if (code === 4) continue
        // 32 sous la base des utilisateurs : base renommée ou déplacée, erreur de configuration (rien n'est désactivé).
        if (code === 32 && !f.base) throw new IdpError('E_IDP_CONFIG', 'USER_BASE_MISSING')
        if (code !== 32) throw ldapError(err, 'E_IDP_BIND')
      }
      if (entries.length > 1) continue
      const entry = entries[0]
      if (!entry) {
        out.set(subject, null)
        continue
      }
      const uname = first(entry, config.username_attribute) ?? first(entry, 'uid') ?? first(entry, 'sAMAccountName') ?? ''
      out.set(subject, identityOf(config, entry, uname, await groupsOf(conn, config, entry, uname)))
    }
  }
  finally {
    await safeUnbind(conn)
  }
  return out
}
