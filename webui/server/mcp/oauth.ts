// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.4 (M6) : serveur d'autorisation OAuth 2.1 intégré au point MCP, selon la
// spécification d'autorisation MCP (2026-07-28).
// - Code d'autorisation + PKCE S256 seulement ; clients publics (sans secret).
// - Clients : document de métadonnées (CIMD, client_id = URL HTTPS), préféré ;
//   enregistrement dynamique (RFC 7591) gardé pour la compatibilité. Le
//   document de Claude Code est connu de l'appliance, qui marche donc sans
//   Internet ; un autre document est téléchargé sans redirection, sans adresse
//   privée ni de l'appliance, 64 Kio au plus, puis gardé 24 heures.
// - Audience (RFC 8707) : le seul point MCP de l'appliance.
// - Une autorisation est une ligne de mcp_tokens de type « oauth » : mêmes
//   portées, projets, durée (90 jours au plus), révocation et contrôles que les
//   jetons personnels. Jeton d'accès « sco_ » d'une heure ; jeton de
//   rafraîchissement « scr_ » renouvelé à chaque usage : un jeton déjà utilisé
//   qui revient (vol probable) révoque l'autorisation, comme un code rejoué.
// - Une seule autorisation active par utilisateur et par client : la nouvelle
//   remplace l'ancienne.

import { createHash, randomInt, timingSafeEqual } from 'node:crypto'
import { isIP } from 'node:net'
import { z } from 'zod'
import type pg from 'pg'
import type { Queryable } from '../utils/db'
import { writeAudit } from '../utils/audit'
import type { Role } from '#shared/schemas'
import { applianceAddresses } from '../notify/outbound'
import { createHttpsTransport, forbiddenResolvedAddress } from '../forges/http'
import { MCP_ACTION_SCOPES, MCP_SCOPES, MAX_DAYS, hashMcpToken, type McpScope } from './tokens'

export const ACCESS_TTL_S = 3600
export const REQUEST_TTL_S = 600
export const CODE_TTL_S = 60
export const CIMD_CACHE_S = 24 * 3600
export const CIMD_MAX_BYTES = 64 * 1024
export const CIMD_TIMEOUT_MS = 5000
/** Autorisations OAuth actives par utilisateur (une par client). */
export const MAX_GRANTS_PER_USER = 10
/** Demandes en attente, tous clients confondus (contre l'engorgement). */
export const MAX_PENDING_REQUESTS = 20000
/** Clients enregistrés dynamiquement, au total. */
export const MAX_DCR_CLIENTS = 500
/** Documents de métadonnées (CIMD) gardés, au total : au-delà, un nouveau client est refusé. */
export const MAX_CIMD_CLIENTS = 1000

export const ACCESS_TOKEN_RE = /^sco_[A-Za-z0-9]{40}$/
export const REFRESH_TOKEN_RE = /^scr_[A-Za-z0-9]{40}$/
const DCR_CLIENT_RE = /^scc_[A-Za-z0-9]{32}$/
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

/**
 * Document de métadonnées de Claude Code, tel que publié par Anthropic : connu
 * d'avance pour qu'une appliance sans Internet accepte Claude Code. C'est
 * l'identifiant public du client imposé par le protocole (CIMD), pas une
 * infrastructure de l'appliance ni d'un client.
 */
export const CLAUDE_CODE_CLIENT_ID = 'https://claude.ai/oauth/claude-code-client-metadata'
const BUILTIN_CLIENTS: Record<string, { client_name: string, redirect_uris: string[] }> = {
  [CLAUDE_CODE_CLIENT_ID]: { client_name: 'Claude Code', redirect_uris: ['http://localhost/callback', 'http://127.0.0.1/callback'] },
}

/** Erreur OAuth (RFC 6749 § 5.2) : code normalisé et description sans secret. */
export class OAuthError extends Error {
  constructor(public readonly error: string, public readonly description: string, public readonly status = 400) {
    super(`${error}: ${description}`)
  }
}

/**
 * Erreur dont les écritures déjà faites doivent rester : code marqué utilisé,
 * autorisation révoquée après un rejeu.
 */
export class CommittedOAuthError extends OAuthError {}

/** Transaction dont une CommittedOAuthError valide les écritures avant d'être relancée. */
export async function oauthTransaction<T>(p: pg.Pool, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await p.connect()
  try {
    await client.query('BEGIN')
    let result: T
    try {
      result = await fn(client)
    }
    catch (err) {
      if (err instanceof CommittedOAuthError) await client.query('COMMIT')
      else await client.query('ROLLBACK').catch(() => {})
      throw err
    }
    await client.query('COMMIT')
    return result
  }
  finally {
    client.release()
  }
}

function random(n: number): string {
  let s = ''
  for (let i = 0; i < n; i++) s += ALPHABET[randomInt(ALPHABET.length)]
  return s
}

const sha256hex = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')
const b64url = (b: Buffer) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g
/** Nom de client affiché dans la page de consentement : texte nu, borné. */
export function cleanClientName(raw: unknown, fallback: string): string {
  const s = typeof raw === 'string' ? raw.normalize('NFC').replace(CONTROL_RE, '').trim().slice(0, 100) : ''
  return s || fallback
}

// ---- audience et portées ----------------------------------------------------------

/** La ressource demandée (RFC 8707) est-elle l'une des audiences du point MCP ? */
export function resourceAllowed(raw: string, audiences: readonly string[]): boolean {
  return audiences.some(a => resourceMatches(raw, a))
}

/** La ressource demandée (RFC 8707) est-elle ce point MCP ? */
export function resourceMatches(raw: string, endpoint: string): boolean {
  let u: URL
  let e: URL
  try {
    u = new URL(raw)
    e = new URL(endpoint)
  }
  catch {
    return false
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) return false
  return u.host.toLowerCase() === e.host.toLowerCase() && u.pathname.replace(/\/$/, '') === e.pathname
}

/** Portées OAuth demandées : « offline_access » est ignorée, une portée inconnue refusée. */
export function parseScopes(raw: string | undefined | null): McpScope[] {
  const out = new Set<McpScope>()
  for (const s of (raw ?? '').split(' ').filter(Boolean)) {
    if (s === 'offline_access') continue
    if (!(MCP_SCOPES as readonly string[]).includes(s)) throw new OAuthError('invalid_scope', `unknown scope: ${s.slice(0, 40)}`)
    out.add(s as McpScope)
  }
  out.add('read')
  return MCP_SCOPES.filter(s => out.has(s))
}

// ---- adresses de redirection ------------------------------------------------------

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

function parseRedirect(raw: string): URL | null {
  if (raw.length > 512) return null
  try {
    const u = new URL(raw)
    if (u.username || u.password || u.hash) return null
    if (u.protocol === 'https:') return u
    if (u.protocol === 'http:' && LOOPBACK_HOSTS.has(u.hostname.toLowerCase())) return u
    return null
  }
  catch {
    return null
  }
}

/** Adresse de redirection admise à l'enregistrement : HTTPS, ou HTTP sur l'adresse de bouclage. */
export function validRedirectUri(raw: string): boolean {
  return parseRedirect(raw) !== null
}

export function isLoopbackRedirect(raw: string): boolean {
  const u = parseRedirect(raw)
  return !!u && u.protocol === 'http:'
}

/**
 * Comparaison exacte avec une adresse enregistrée ; sur l'adresse de bouclage
 * en HTTP, le port est libre (RFC 8252 § 7.3 : le client choisit son port).
 */
export function redirectMatches(registered: readonly string[], presented: string): boolean {
  const p = parseRedirect(presented)
  if (!p) return false
  return registered.some((r) => {
    if (r === presented) return true
    const u = parseRedirect(r)
    if (!u || u.protocol !== 'http:' || p.protocol !== 'http:') return false
    return u.hostname.toLowerCase() === p.hostname.toLowerCase() && u.pathname === p.pathname && u.search === p.search
  })
}

// ---- clients ----------------------------------------------------------------------

export interface OAuthClient {
  client_id: string
  kind: 'builtin' | 'cimd' | 'dcr'
  client_name: string
  redirect_uris: string[]
}

/** Adresse privée : refusée pour un document de métadonnées (contre la falsification de requête). */
export function privateAddress(address: string): boolean {
  let a = address.toLowerCase().split('%')[0]!.replace(/^\[|\]$/g, '')
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a)
  if (mapped) a = mapped[1]!
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(a)
  if (hex) {
    const hi = Number.parseInt(hex[1]!, 16)
    const lo = Number.parseInt(hex[2]!, 16)
    a = `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`
  }
  if (isIP(a) === 4) {
    const [x, y] = a.split('.').map(Number) as [number, number]
    return x === 10 || x === 0 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 100 && y >= 64 && y <= 127)
      || (x === 198 && (y === 18 || y === 19))
  }
  return /^f[cd][0-9a-f]{2}:/.test(a)
}

export function refuseCimdAddress(address: string): boolean {
  const a = address.toLowerCase().split('%')[0]!
  return forbiddenResolvedAddress(a) || privateAddress(a) || applianceAddresses().has(a)
}

/** Téléchargement d'un document de métadonnées : remplaçable par les tests. */
export type CimdFetcher = (url: URL) => Promise<{ status: number, contentType: string, body: string }>

const cimdTransport = createHttpsTransport({ refuseAddress: refuseCimdAddress })

const defaultCimdFetcher: CimdFetcher = async (url) => {
  const res = await cimdTransport(url.toString(), {
    method: 'GET',
    headers: { 'accept': 'application/json', 'user-agent': 'scanoria-oauth' },
    signal: AbortSignal.timeout(CIMD_TIMEOUT_MS),
  } as RequestInit)
  const reader = res.body?.getReader()
  const chunks: Uint8Array[] = []
  let size = 0
  if (reader) {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > CIMD_MAX_BYTES) {
        await reader.cancel().catch(() => {})
        throw new OAuthError('invalid_client', 'client metadata document too large')
      }
      chunks.push(value)
    }
  }
  return { status: res.status, contentType: res.headers.get('content-type') ?? '', body: Buffer.concat(chunks).toString('utf8') }
}

let cimdFetcher: CimdFetcher = defaultCimdFetcher
export function setCimdFetcher(fn: CimdFetcher | null): void {
  cimdFetcher = fn ?? defaultCimdFetcher
}

/** client_id en forme d'URL de document (CIMD) : HTTPS, avec un chemin, sans fragment ni identifiants. */
export function cimdUrl(clientId: string): URL | null {
  if (clientId.length > 512) return null
  try {
    const u = new URL(clientId)
    if (u.protocol !== 'https:' || u.username || u.password || u.hash || u.pathname === '/' || u.toString() !== clientId) return null
    if (isIP(u.hostname.replace(/^\[|\]$/g, '')) && refuseCimdAddress(u.hostname.replace(/^\[|\]$/g, ''))) return null
    if (/^(localhost|.+\.localhost)$/i.test(u.hostname)) return null
    return u
  }
  catch {
    return null
  }
}

const CimdDocument = z.object({
  client_id: z.string(),
  client_name: z.string().max(400).optional(),
  redirect_uris: z.array(z.string().max(512)).min(1).max(10),
  token_endpoint_auth_method: z.string().max(100).optional(),
})

async function fetchCimd(url: URL): Promise<{ client_name: string, redirect_uris: string[] }> {
  let r: Awaited<ReturnType<CimdFetcher>>
  try {
    r = await cimdFetcher(url)
  }
  catch (e) {
    if (e instanceof OAuthError) throw e
    throw new OAuthError('invalid_client', 'client metadata document unreachable')
  }
  if (r.status !== 200) throw new OAuthError('invalid_client', `client metadata document answered HTTP ${r.status}`)
  if (!/^application\/(?:[\w.+-]+\+)?json\b/i.test(r.contentType)) throw new OAuthError('invalid_client', 'client metadata document is not JSON')
  let doc: z.infer<typeof CimdDocument>
  try {
    doc = CimdDocument.parse(JSON.parse(r.body))
  }
  catch {
    throw new OAuthError('invalid_client', 'invalid client metadata document')
  }
  if (doc.client_id !== url.toString()) throw new OAuthError('invalid_client', 'client_id does not match the document URL')
  if (doc.token_endpoint_auth_method && doc.token_endpoint_auth_method !== 'none') throw new OAuthError('invalid_client', 'only public clients are supported')
  if (!doc.redirect_uris.every(validRedirectUri)) throw new OAuthError('invalid_client', 'redirect_uris must be HTTPS or loopback HTTP')
  return { client_name: cleanClientName(doc.client_name, url.hostname), redirect_uris: doc.redirect_uris }
}

/** Client désigné par son client_id ; lève invalid_client s'il est inconnu ou invalide. */
export async function resolveClient(db: Queryable, clientId: string): Promise<OAuthClient> {
  const builtin = BUILTIN_CLIENTS[clientId]
  if (builtin) return { client_id: clientId, kind: 'builtin', ...builtin }
  if (DCR_CLIENT_RE.test(clientId)) {
    const r = await db.query<{ client_name: string, redirect_uris: string[] }>(
      `SELECT client_name, redirect_uris FROM mcp_oauth_clients WHERE client_id = $1 AND kind = 'dcr'`, [clientId])
    if (!r.rows[0]) throw new OAuthError('invalid_client', 'unknown client')
    return { client_id: clientId, kind: 'dcr', ...r.rows[0] }
  }
  const url = cimdUrl(clientId)
  if (!url) throw new OAuthError('invalid_client', 'client_id must be an HTTPS metadata document URL or a registered client')
  const cached = await db.query<{ client_name: string, redirect_uris: string[], fresh: boolean }>(
    `SELECT client_name, redirect_uris, fetched_at > now() - make_interval(secs => $2) AS fresh
       FROM mcp_oauth_clients WHERE client_id = $1 AND kind = 'cimd'`, [clientId, CIMD_CACHE_S])
  const c = cached.rows[0]
  if (c?.fresh) return { client_id: clientId, kind: 'cimd', client_name: c.client_name, redirect_uris: c.redirect_uris }
  if (!c) {
    const n = await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM mcp_oauth_clients WHERE kind = 'cimd'`)
    if ((n.rows[0]?.n ?? 0) >= MAX_CIMD_CLIENTS) throw new OAuthError('invalid_client', 'too many client metadata documents')
  }
  let doc: { client_name: string, redirect_uris: string[] }
  try {
    doc = await fetchCimd(url)
  }
  catch (e) {
    // Document momentanément injoignable : la copie gardée sert encore.
    if (c) return { client_id: clientId, kind: 'cimd', client_name: c.client_name, redirect_uris: c.redirect_uris }
    throw e
  }
  await db.query(
    `INSERT INTO mcp_oauth_clients (client_id, kind, client_name, redirect_uris) VALUES ($1, 'cimd', $2, $3)
     ON CONFLICT (client_id) DO UPDATE SET client_name = EXCLUDED.client_name, redirect_uris = EXCLUDED.redirect_uris, fetched_at = now()
     WHERE mcp_oauth_clients.kind = 'cimd'`,
    [clientId, doc.client_name, doc.redirect_uris])
  return { client_id: clientId, kind: 'cimd', ...doc }
}

export const RegisterSchema = z.object({
  redirect_uris: z.array(z.string().max(512)).min(1).max(10),
  client_name: z.string().max(400).optional(),
  token_endpoint_auth_method: z.string().max(100).optional(),
  grant_types: z.array(z.string().max(100)).max(10).optional(),
  response_types: z.array(z.string().max(100)).max(10).optional(),
})

/** Enregistrement dynamique (RFC 7591) : toujours un client public. */
export async function registerClient(db: Queryable, raw: unknown): Promise<Record<string, unknown>> {
  const p = RegisterSchema.safeParse(raw)
  if (!p.success) throw new OAuthError('invalid_client_metadata', 'invalid registration request')
  const body = p.data
  if (!body.redirect_uris.every(validRedirectUri)) throw new OAuthError('invalid_redirect_uri', 'redirect_uris must be HTTPS or loopback HTTP')
  if (body.grant_types && !body.grant_types.every(g => g === 'authorization_code' || g === 'refresh_token')) {
    throw new OAuthError('invalid_client_metadata', 'unsupported grant_types')
  }
  if (body.response_types && !body.response_types.every(r => r === 'code')) throw new OAuthError('invalid_client_metadata', 'unsupported response_types')
  const n = await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM mcp_oauth_clients WHERE kind = 'dcr'`)
  if ((n.rows[0]?.n ?? 0) >= MAX_DCR_CLIENTS) throw new OAuthError('temporarily_unavailable', 'too many registered clients', 503)
  const clientId = `scc_${random(32)}`
  const name = cleanClientName(body.client_name, 'Client MCP')
  const r = await db.query<{ at: number }>(
    `INSERT INTO mcp_oauth_clients (client_id, kind, client_name, redirect_uris) VALUES ($1, 'dcr', $2, $3)
     RETURNING extract(epoch FROM created_at)::bigint AS at`,
    [clientId, name, body.redirect_uris])
  return {
    client_id: clientId,
    client_id_issued_at: Number(r.rows[0]!.at),
    client_name: name,
    redirect_uris: body.redirect_uris,
    token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
  }
}

// ---- demande d'autorisation -------------------------------------------------------

export interface AuthorizeParams {
  response_type?: string
  client_id?: string
  redirect_uri?: string
  code_challenge?: string
  code_challenge_method?: string
  state?: string
  scope?: string
  resource?: string
}

/** Erreur à renvoyer au client par son adresse de redirection (le client et l'adresse sont sûrs). */
export class RedirectableError extends OAuthError {}

/**
 * Valide une demande d'autorisation. Client ou adresse de redirection invalide :
 * OAuthError (aucune redirection vers une adresse non vérifiée). Le reste :
 * RedirectableError, renvoyée au client.
 */
export async function checkAuthorize(db: Queryable, q: AuthorizeParams, audiences: readonly string[]): Promise<{ client: OAuthClient, redirect_uri: string, scopes: McpScope[] }> {
  if (!q.client_id) throw new OAuthError('invalid_request', 'client_id is required')
  const client = await resolveClient(db, q.client_id)
  if (!q.redirect_uri || !redirectMatches(client.redirect_uris, q.redirect_uri)) throw new OAuthError('invalid_request', 'redirect_uri is not registered for this client')
  if (q.state !== undefined && q.state.length > 512) throw new OAuthError('invalid_request', 'state too long')
  if (q.response_type !== 'code') throw new RedirectableError('unsupported_response_type', 'only response_type=code is supported')
  if (q.code_challenge_method !== 'S256' || !q.code_challenge || !CHALLENGE_RE.test(q.code_challenge)) {
    throw new RedirectableError('invalid_request', 'PKCE with code_challenge_method=S256 is required')
  }
  if (q.resource !== undefined && !resourceAllowed(q.resource, audiences)) throw new RedirectableError('invalid_target', 'resource must be this appliance MCP endpoint')
  let scopes: McpScope[]
  try {
    scopes = parseScopes(q.scope)
  }
  catch (e) {
    throw new RedirectableError('invalid_scope', e instanceof OAuthError ? e.description : 'invalid scope')
  }
  return { client, redirect_uri: q.redirect_uri, scopes }
}

export async function createAuthRequest(db: Queryable, a: { client: OAuthClient, redirect_uri: string, scopes: McpScope[], state?: string, code_challenge: string, issuer: string }): Promise<string> {
  const pending = await db.query<{ n: number }>(
    'SELECT count(*)::int AS n FROM mcp_oauth_requests WHERE expires_at > now() AND used_at IS NULL')
  if ((pending.rows[0]?.n ?? 0) >= MAX_PENDING_REQUESTS) throw new RedirectableError('temporarily_unavailable', 'too many pending authorization requests')
  const r = await db.query<{ id: string }>(
    `INSERT INTO mcp_oauth_requests (client_id, issuer, redirect_uri, state, code_challenge, scopes, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7)) RETURNING id::text`,
    [a.client.client_id, a.issuer, a.redirect_uri, a.state ?? null, a.code_challenge, a.scopes, REQUEST_TTL_S])
  return r.rows[0]!.id
}

/** Adresse de retour vers le client, avec le paramètre « iss » (RFC 9207). */
export function clientRedirect(redirectUri: string, params: Record<string, string | null | undefined>, issuer: string): string {
  const u = new URL(redirectUri)
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined) u.searchParams.set(k, v)
  u.searchParams.set('iss', issuer)
  return u.toString()
}

// ---- consentement -----------------------------------------------------------------

export interface PendingRequestView {
  id: string
  client_id: string
  client_name: string
  client_kind: OAuthClient['kind']
  /** Nom d'hôte du document CIMD, ou null pour un client enregistré dynamiquement. */
  client_host: string | null
  redirect_host: string
  redirect_loopback: boolean
  scopes: McpScope[]
  expires_at: string
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

interface RequestRow {
  id: string
  client_id: string
  issuer: string
  redirect_uri: string
  state: string | null
  scopes: string[]
  expires_at: string
}

async function pendingRow(db: Queryable, id: string, lock = false): Promise<RequestRow | null> {
  if (!UUID_RE.test(id)) return null
  const r = await db.query<RequestRow>(
    `SELECT id::text, client_id, issuer, redirect_uri, state, scopes,
            to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at
       FROM mcp_oauth_requests
      WHERE id = $1 AND used_at IS NULL AND code_hash IS NULL AND expires_at > now() ${lock ? 'FOR UPDATE' : ''}`, [id])
  return r.rows[0] ?? null
}

export async function getPendingRequest(db: Queryable, id: string): Promise<PendingRequestView | null> {
  const row = await pendingRow(db, id)
  if (!row) return null
  const client = await resolveClient(db, row.client_id).catch(() => null)
  if (!client) return null
  const red = new URL(row.redirect_uri)
  return {
    id: row.id,
    client_id: client.client_id,
    client_name: client.client_name,
    client_kind: client.kind,
    client_host: client.kind === 'dcr' ? null : new URL(client.client_id).hostname,
    redirect_host: red.host,
    redirect_loopback: isLoopbackRedirect(row.redirect_uri),
    scopes: row.scopes.filter((s): s is McpScope => (MCP_SCOPES as readonly string[]).includes(s)),
    expires_at: row.expires_at,
  }
}

export const ConsentSchema = z.strictObject({
  approve: z.boolean(),
  scopes: z.array(z.enum(MCP_SCOPES)).min(1).max(MCP_SCOPES.length).default(['read'])
    .refine(s => s.includes('read'), { message: 'read is required' }),
  project_ids: z.array(z.string().uuid()).min(1).max(50).nullable().default(null),
  days: z.number().int().min(1).max(MAX_DAYS).default(30),
})
export type Consent = z.infer<typeof ConsentSchema>

export class ConsentError extends Error {
  constructor(public readonly code: string, public readonly status = 400) {
    super(code)
  }
}

/**
 * Décision de l'utilisateur sur une demande. Rend l'adresse vers laquelle le
 * navigateur repart : le code (60 secondes, usage unique), ou access_denied.
 * À appeler dans une transaction.
 */
export async function decideRequest(db: Queryable, id: string, user: { id: number, role: Role }, c: Consent): Promise<{ redirect: string, client: OAuthClient, code?: string }> {
  const row = await pendingRow(db, id, true)
  if (!row) throw new ConsentError('E_NOT_FOUND', 404)
  const client = await resolveClient(db, row.client_id).catch(() => null)
  if (!client) throw new ConsentError('E_NOT_FOUND', 404)
  if (!c.approve) {
    await db.query('UPDATE mcp_oauth_requests SET used_at = now(), user_id = $2 WHERE id = $1', [id, user.id])
    return { client, redirect: clientRedirect(row.redirect_uri, { error: 'access_denied', state: row.state }, row.issuer) }
  }
  const scopes = [...new Set(c.scopes)]
  if (scopes.some(s => MCP_ACTION_SCOPES.includes(s)) && user.role !== 'operator' && user.role !== 'admin') throw new ConsentError('E_MCP_SCOPE')
  let projectIds: string[] | null = null
  if (c.project_ids) {
    projectIds = [...new Set(c.project_ids.map(x => x.toLowerCase()))]
    const ok = await db.query<{ n: number }>(
      'SELECT count(*)::int AS n FROM projects WHERE id = ANY($1::uuid[]) AND archived_at IS NULL AND NOT ai_opt_out', [projectIds])
    if ((ok.rows[0]?.n ?? 0) !== projectIds.length) throw new ConsentError('E_MCP_PROJECT')
  }
  // Même verrou que la création des jetons : le plafond reste exact entre deux accords simultanés.
  await db.query(`SELECT pg_advisory_xact_lock(hashtext('scanoria.mcp-token:' || $1::text))`, [user.id])
  const active = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM mcp_tokens WHERE user_id = $1 AND kind = 'oauth' AND client_id <> $2
        AND revoked_at IS NULL AND expires_at > now()`, [user.id, client.client_id])
  if ((active.rows[0]?.n ?? 0) >= MAX_GRANTS_PER_USER) throw new ConsentError('E_MCP_TOKEN_LIMIT', 409)
  const code = b64url(Buffer.from(random(48)))
  await db.query(
    `UPDATE mcp_oauth_requests SET user_id = $2, code_hash = $3, code_expires_at = now() + make_interval(secs => $4),
            grant_scopes = $5, project_ids = $6::uuid[], grant_days = $7
      WHERE id = $1`,
    [id, user.id, sha256hex(code), CODE_TTL_S, scopes, projectIds, c.days])
  return { client, code, redirect: clientRedirect(row.redirect_uri, { code, state: row.state }, row.issuer) }
}

// ---- jetons -----------------------------------------------------------------------

export interface TokenResponse {
  access_token: string
  token_type: 'Bearer'
  expires_in: number
  refresh_token: string
  scope: string
}

async function issueTokens(db: Queryable, grantId: string, scopes: string[]): Promise<TokenResponse> {
  const access = `sco_${random(40)}`
  const refresh = `scr_${random(40)}`
  const r = await db.query<{ expires_in: number }>(
    `WITH g AS (SELECT expires_at FROM mcp_tokens WHERE id = $1),
          a AS (INSERT INTO mcp_oauth_tokens (token_hash, grant_id, kind, expires_at)
                SELECT $2, $1, 'access', least(now() + make_interval(secs => $4), g.expires_at) FROM g RETURNING expires_at),
          r AS (INSERT INTO mcp_oauth_tokens (token_hash, grant_id, kind, expires_at)
                SELECT $3, $1, 'refresh', g.expires_at FROM g RETURNING 1)
     SELECT greatest(1, extract(epoch FROM a.expires_at - now()))::int AS expires_in FROM a, r`,
    [grantId, hashMcpToken(access), hashMcpToken(refresh), ACCESS_TTL_S])
  if (!r.rows[0]) throw new OAuthError('invalid_grant', 'authorization not found')
  return { access_token: access, token_type: 'Bearer', expires_in: r.rows[0].expires_in, refresh_token: refresh, scope: scopes.join(' ') }
}

async function revokeGrant(db: Queryable, grantId: string, reason: string): Promise<void> {
  const r = await db.query<{ user_id: string, client_id: string }>(
    `UPDATE mcp_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING user_id::text, client_id`, [grantId])
  await db.query('DELETE FROM mcp_oauth_tokens WHERE grant_id = $1 AND kind = $2', [grantId, 'access'])
  if (r.rows[0]) {
    await writeAudit(db, {
      actor: { type: 'system' }, action: 'mcp.oauth-revoke', outcome: 'success', targetType: 'mcp-token', targetId: grantId,
      details: { reason, user_id: Number(r.rows[0].user_id), client_id: r.rows[0].client_id },
    })
  }
}

/** PKCE S256 (RFC 7636) en temps constant. */
export function pkceMatches(verifier: string, challenge: string): boolean {
  if (!VERIFIER_RE.test(verifier) || !CHALLENGE_RE.test(challenge)) return false
  const computed = Buffer.from(b64url(createHash('sha256').update(verifier, 'ascii').digest()))
  const expected = Buffer.from(challenge)
  return computed.length === expected.length && timingSafeEqual(computed, expected)
}

export interface TokenParams {
  grant_type?: string
  code?: string
  redirect_uri?: string
  client_id?: string
  code_verifier?: string
  refresh_token?: string
  resource?: string
}

/** Échange du code : à appeler dans une transaction. Rend le résultat ou lève OAuthError. */
export async function exchangeCode(db: Queryable, p: TokenParams, audiences: readonly string[]): Promise<{ response: TokenResponse, grantId: string, userId: number, clientId: string }> {
  if (!p.code || !p.client_id || !p.redirect_uri || !p.code_verifier) throw new OAuthError('invalid_request', 'code, client_id, redirect_uri and code_verifier are required')
  if (p.resource !== undefined && !resourceAllowed(p.resource, audiences)) throw new OAuthError('invalid_target', 'resource must be this appliance MCP endpoint')
  const hash = sha256hex(p.code)
  const r = await db.query<{
    id: string
    client_id: string
    redirect_uri: string
    code_challenge: string
    user_id: string
    grant_scopes: string[]
    project_ids: string[] | null
    grant_days: number
    used: boolean
    fresh: boolean
    grant_id: string | null
  }>(
    `SELECT id::text, client_id, redirect_uri, code_challenge, user_id::text, grant_scopes,
            (SELECT array_agg(x::text) FROM unnest(project_ids) x) AS project_ids, grant_days,
            used_at IS NOT NULL AS used, code_expires_at > now() AS fresh, grant_id::text
       FROM mcp_oauth_requests WHERE code_hash = $1 FOR UPDATE`, [hash])
  const row = r.rows[0]
  if (!row) throw new OAuthError('invalid_grant', 'invalid authorization code')
  if (row.used) {
    // Code rejoué : l'autorisation qu'il a créée tombe (RFC 6749 § 4.1.2).
    if (row.grant_id) await revokeGrant(db, row.grant_id, 'code-replay')
    throw new CommittedOAuthError('invalid_grant', 'authorization code already used')
  }
  await db.query('UPDATE mcp_oauth_requests SET used_at = now() WHERE id = $1', [row.id])
  if (!row.fresh) throw new CommittedOAuthError('invalid_grant', 'authorization code expired')
  if (row.client_id !== p.client_id || row.redirect_uri !== p.redirect_uri) throw new CommittedOAuthError('invalid_grant', 'client_id or redirect_uri mismatch')
  if (!pkceMatches(p.code_verifier, row.code_challenge)) throw new CommittedOAuthError('invalid_grant', 'PKCE verification failed')

  const userId = Number(row.user_id)
  await db.query(`SELECT pg_advisory_xact_lock(hashtext('scanoria.mcp-token:' || $1::text))`, [userId])
  const u = await db.query<{ role: Role, usable: boolean }>(
    `SELECT role, (is_active AND NOT must_change_password AND (locked_until IS NULL OR locked_until <= now())) AS usable
       FROM users WHERE id = $1`, [userId])
  if (!u.rows[0]?.usable) throw new CommittedOAuthError('invalid_grant', 'account unusable')
  let scopes = row.grant_scopes
  // Rôle changé depuis le consentement : les portées d'action tombent.
  if (u.rows[0].role !== 'operator' && u.rows[0].role !== 'admin') scopes = scopes.filter(s => s === 'read')
  let projectIds = row.project_ids
  if (projectIds) {
    const ok = await db.query<{ id: string }>(
      'SELECT id::text FROM projects WHERE id = ANY($1::uuid[]) AND archived_at IS NULL AND NOT ai_opt_out', [projectIds])
    projectIds = ok.rows.map(x => x.id)
    if (!projectIds.length) throw new CommittedOAuthError('invalid_grant', 'no project left in this authorization')
  }
  const client = await resolveClient(db, row.client_id)
  await db.query(
    `UPDATE mcp_tokens SET revoked_at = now(), revoked_by = $1
      WHERE user_id = $1 AND kind = 'oauth' AND client_id = $2 AND revoked_at IS NULL`, [userId, client.client_id])
  const g = await db.query<{ id: string }>(
    `INSERT INTO mcp_tokens (user_id, name, token_hash, prefix, scopes, project_ids, expires_at, kind, client_id)
     VALUES ($1, $2, $3, $4, $5, $6::uuid[], now() + make_interval(days => $7::int), 'oauth', $8) RETURNING id::text`,
    // token_hash : empreinte d'une valeur jamais remise (les jetons OAuth sont dans mcp_oauth_tokens).
    [userId, client.client_name, hashMcpToken(`sco_${random(40)}`), `sco_${random(4)}`, scopes, projectIds, row.grant_days, client.client_id])
  const grantId = g.rows[0]!.id
  await db.query('UPDATE mcp_oauth_requests SET grant_id = $2 WHERE id = $1', [row.id, grantId])
  await db.query('UPDATE mcp_oauth_clients SET last_used_at = now() WHERE client_id = $1', [client.client_id])
  return { response: await issueTokens(db, grantId, scopes), grantId, userId, clientId: client.client_id }
}

/** Rafraîchissement avec rotation : à appeler dans une transaction. */
export async function refreshTokens(db: Queryable, p: TokenParams, audiences: readonly string[]): Promise<TokenResponse> {
  if (!p.refresh_token || !p.client_id) throw new OAuthError('invalid_request', 'refresh_token and client_id are required')
  if (p.resource !== undefined && !resourceAllowed(p.resource, audiences)) throw new OAuthError('invalid_target', 'resource must be this appliance MCP endpoint')
  if (!REFRESH_TOKEN_RE.test(p.refresh_token)) throw new OAuthError('invalid_grant', 'invalid refresh token')
  const r = await db.query<{
    grant_id: string
    used: boolean
    expired: boolean
    client_id: string
    revoked: boolean
    grant_expired: boolean
    scopes: string[]
    usable: boolean
    role: Role
  }>(
    `SELECT o.grant_id::text, o.used_at IS NOT NULL AS used, o.expires_at <= now() AS expired,
            t.client_id, t.revoked_at IS NOT NULL AS revoked, t.expires_at <= now() AS grant_expired, t.scopes, u.role,
            (u.is_active AND NOT u.must_change_password AND (u.locked_until IS NULL OR u.locked_until <= now())) AS usable
       FROM mcp_oauth_tokens o JOIN mcp_tokens t ON t.id = o.grant_id JOIN users u ON u.id = t.user_id
      WHERE o.token_hash = $1 AND o.kind = 'refresh' FOR UPDATE OF o, t`, [hashMcpToken(p.refresh_token)])
  const row = r.rows[0]
  if (!row || row.client_id !== p.client_id) throw new OAuthError('invalid_grant', 'invalid refresh token')
  if (row.used) {
    await revokeGrant(db, row.grant_id, 'refresh-reuse')
    throw new CommittedOAuthError('invalid_grant', 'refresh token already used')
  }
  if (row.revoked || row.expired || row.grant_expired || !row.usable) throw new OAuthError('invalid_grant', 'authorization revoked or expired')
  await db.query('UPDATE mcp_oauth_tokens SET used_at = now() WHERE token_hash = $1', [hashMcpToken(p.refresh_token)])
  let scopes = row.scopes
  if (row.role !== 'operator' && row.role !== 'admin') scopes = scopes.filter(s => s === 'read')
  if (scopes.length !== row.scopes.length) await db.query('UPDATE mcp_tokens SET scopes = $2 WHERE id = $1', [row.grant_id, scopes])
  return await issueTokens(db, row.grant_id, scopes)
}

/** Révocation (RFC 7009) : un jeton d'accès ou de rafraîchissement fait tomber toute l'autorisation. */
export async function revokeToken(db: Queryable, token: string | undefined, clientId: string | undefined): Promise<void> {
  if (!token || !(ACCESS_TOKEN_RE.test(token) || REFRESH_TOKEN_RE.test(token))) return
  const r = await db.query<{ grant_id: string, client_id: string }>(
    `SELECT o.grant_id::text, t.client_id FROM mcp_oauth_tokens o JOIN mcp_tokens t ON t.id = o.grant_id WHERE o.token_hash = $1`,
    [hashMcpToken(token)])
  const row = r.rows[0]
  if (!row || (clientId !== undefined && clientId !== row.client_id)) return
  await revokeGrant(db, row.grant_id, 'client-revocation')
}

// ---- métadonnées ------------------------------------------------------------------

export function protectedResourceMetadata(endpoint: string, issuer: string): Record<string, unknown> {
  return {
    resource: endpoint,
    authorization_servers: [issuer],
    scopes_supported: [...MCP_SCOPES],
    bearer_methods_supported: ['header'],
    resource_name: 'Scanoria',
  }
}

export function authorizationServerMetadata(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    registration_endpoint: `${issuer}/oauth/register`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    revocation_endpoint_auth_methods_supported: ['none'],
    scopes_supported: [...MCP_SCOPES],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
  }
}

// ---- purge ------------------------------------------------------------------------

let lastPurge = 0

/** Purge horaire : demandes et jetons expirés, clients inutilisés, autorisations OAuth tombées depuis 30 jours. */
export async function purgeOAuth(db: Queryable, force = false): Promise<void> {
  if (!force && Date.now() - lastPurge < 3_600_000) return
  lastPurge = Date.now()
  await db.query(`DELETE FROM mcp_oauth_requests WHERE expires_at < now() - interval '1 day'`)
  await db.query(`DELETE FROM mcp_oauth_tokens WHERE expires_at < now()`)
  await db.query(`DELETE FROM mcp_tokens WHERE kind = 'oauth' AND (revoked_at < now() - interval '30 days' OR expires_at < now() - interval '30 days')`)
  await db.query(
    `DELETE FROM mcp_oauth_clients c
      WHERE ((c.kind = 'dcr' AND c.last_used_at IS NULL AND c.created_at < now() - interval '1 day')
          OR coalesce(c.last_used_at, c.fetched_at) < now() - interval '90 days')
        AND NOT EXISTS (SELECT 1 FROM mcp_tokens t WHERE t.client_id = c.client_id AND t.revoked_at IS NULL AND t.expires_at > now())`)
}
