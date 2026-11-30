// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A, contrat 55) : fournisseur OpenID Connect standard.
// - Découverte /.well-known/openid-configuration en HTTPS ; l'émetteur
//   annoncé doit être exactement celui configuré ; points d'accès en HTTPS.
// - Code d'autorisation avec PKCE (S256), `state` et `nonce` aléatoires liés
//   au navigateur (server/auth/pending.ts), à usage unique.
// - Jeton d'identité vérifié avec les fonctions de server/ci/jwt.ts (même
//   rigueur que la CI sans secret, J4) : RS256 ou ES256 seulement, clé du
//   JWKS de l'émetteur, émetteur, audience (et azp), expiration, nonce.
// - Groupes : revendication configurable (chemin pointé), lue dans le jeton
//   d'identité, sinon dans userinfo (même sujet exigé).
// Ni le code, ni les jetons, ni le secret client ne sortent de ce module.

import { createHash, randomBytes } from 'node:crypto'
import type { OidcConfig } from '../config'
import { IdpError } from '../errors'
import { idpJson } from '../net'
import { JwtError, candidateKeys, checkClaims, hasKid, parseJwt, verifySignature } from '../../ci/jwt'
import type { ExternalIdentity } from './types'

export interface OidcDiscovery {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  userinfo_endpoint: string | null
  token_auth: 'client_secret_basic' | 'client_secret_post'
}

const DISCOVERY_TTL_MS = 60 * 60 * 1000
const JWKS_TTL_MS = 60 * 60 * 1000
const JWKS_REFRESH_MIN_MS = 60 * 1000

const discoveryCache = new Map<string, { at: number, doc: OidcDiscovery }>()
const jwksCache = new Map<string, { at: number, jwks: unknown }>()

/** Tests seulement : vide les caches de découverte et de clés. */
export function clearOidcCaches(): void {
  discoveryCache.clear()
  jwksCache.clear()
}

function httpsUrl(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 1024) return null
  try {
    const u = new URL(v)
    return u.protocol === 'https:' && !u.username && !u.password && !u.hash ? u.toString() : null
  }
  catch {
    return null
  }
}

/** Découverte, gardée une heure par émetteur. */
export async function discover(config: OidcConfig, opts: { now?: number, force?: boolean } = {}): Promise<OidcDiscovery> {
  const now = opts.now ?? Date.now()
  const key = `${config.issuer}\n${config.ca ?? ''}`
  const hit = discoveryCache.get(key)
  if (!opts.force && hit && now - hit.at < DISCOVERY_TTL_MS) return hit.doc
  const { status, data } = await idpJson(`${config.issuer}/.well-known/openid-configuration`, { ca: config.ca })
  if (status !== 200) throw new IdpError('E_IDP_DISCOVERY', `HTTP_${status}`)
  // L'émetteur annoncé fait foi pour `iss` ; il ne diffère au plus que d'un « / » final.
  const issuer = data.issuer === config.issuer || data.issuer === `${config.issuer}/` ? data.issuer : null
  if (!issuer) throw new IdpError('E_IDP_DISCOVERY', 'ISSUER_MISMATCH')
  const authorization = httpsUrl(data.authorization_endpoint)
  const token = httpsUrl(data.token_endpoint)
  const jwks = httpsUrl(data.jwks_uri)
  if (!authorization || !token || !jwks) throw new IdpError('E_IDP_DISCOVERY', 'ENDPOINTS')
  const methods = Array.isArray(data.code_challenge_methods_supported) ? data.code_challenge_methods_supported : null
  if (methods && !methods.includes('S256')) throw new IdpError('E_IDP_DISCOVERY', 'NO_PKCE_S256')
  const responseTypes = Array.isArray(data.response_types_supported) ? data.response_types_supported : null
  if (responseTypes && !responseTypes.includes('code')) throw new IdpError('E_IDP_DISCOVERY', 'NO_CODE_FLOW')
  const auth = Array.isArray(data.token_endpoint_auth_methods_supported) ? data.token_endpoint_auth_methods_supported : null
  const doc: OidcDiscovery = {
    issuer,
    authorization_endpoint: authorization,
    token_endpoint: token,
    jwks_uri: jwks,
    userinfo_endpoint: httpsUrl(data.userinfo_endpoint),
    token_auth: auth && !auth.includes('client_secret_basic') && auth.includes('client_secret_post') ? 'client_secret_post' : 'client_secret_basic',
  }
  discoveryCache.set(key, { at: now, doc })
  return doc
}

async function fetchJwks(config: OidcConfig, uri: string): Promise<unknown> {
  const { status, data } = await idpJson(uri, { ca: config.ca })
  if (status !== 200 || !Array.isArray((data as { keys?: unknown }).keys)) throw new IdpError('E_IDP_DISCOVERY', 'JWKS')
  return data
}

/** JWKS en cache ; relu sur un `kid` inconnu, au plus une fois par minute. */
async function jwksFor(config: OidcConfig, uri: string, kid: string | null, now: number): Promise<unknown> {
  const hit = jwksCache.get(uri)
  if (hit && now - hit.at < JWKS_TTL_MS && (hasKid(hit.jwks, kid) || now - hit.at < JWKS_REFRESH_MIN_MS)) return hit.jwks
  const jwks = await fetchJwks(config, uri)
  jwksCache.set(uri, { at: now, jwks })
  return jwks
}

export function base64url(bytes: Buffer): string {
  return bytes.toString('base64url')
}

export interface OidcBegin {
  url: string
  state: string
  nonce: string
  verifier: string
}

/** URL d'autorisation (PKCE S256, state, nonce) vers laquelle le navigateur est renvoyé. */
export async function oidcBegin(config: OidcConfig, redirectUri: string): Promise<OidcBegin> {
  const doc = await discover(config)
  const state = base64url(randomBytes(32))
  const nonce = base64url(randomBytes(32))
  const verifier = base64url(randomBytes(32))
  const challenge = base64url(createHash('sha256').update(verifier, 'ascii').digest())
  const url = new URL(doc.authorization_endpoint)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('client_id', config.client_id)
  url.searchParams.set('redirect_uri', redirectUri)
  url.searchParams.set('scope', config.scopes.join(' '))
  url.searchParams.set('state', state)
  url.searchParams.set('nonce', nonce)
  url.searchParams.set('code_challenge', challenge)
  url.searchParams.set('code_challenge_method', 'S256')
  return { url: url.toString(), state, nonce, verifier }
}

/** Valeur d'une revendication par chemin pointé (« realm_access.roles »). */
export function claimAt(claims: Record<string, unknown>, path: string): unknown {
  let cur: unknown = claims
  for (const part of path.split('.')) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return undefined
    cur = (cur as Record<string, unknown>)[part]
  }
  return cur
}

function groupList(v: unknown): string[] | null {
  if (typeof v === 'string') return v.length <= 1024 ? [v] : []
  if (!Array.isArray(v)) return null
  return v.filter((g): g is string => typeof g === 'string' && g.length > 0 && g.length <= 1024).slice(0, 1000)
}

const str = (v: unknown, max: number): string | null => (typeof v === 'string' && v.length > 0 && v.length <= max ? v : null)

/** Vérifie un jeton d'identité ; rend ses revendications. */
export async function verifyIdToken(config: OidcConfig, doc: OidcDiscovery, raw: string, nonce: string, nowMs = Date.now()): Promise<Record<string, unknown>> {
  try {
    const jwt = parseJwt(raw)
    const jwks = await jwksFor(config, doc.jwks_uri, jwt.header.kid, nowMs)
    verifySignature(jwt, candidateKeys(jwks, jwt.header))
    checkClaims(jwt.claims, { issuer: doc.issuer, audience: config.client_id, nowS: Math.floor(nowMs / 1000) })
    const aud = jwt.claims.aud
    const azp = jwt.claims.azp
    if ((Array.isArray(aud) && aud.length > 1) || azp !== undefined) {
      if (azp !== config.client_id) throw new IdpError('E_IDP_TOKEN', 'AZP')
    }
    if (typeof jwt.claims.nonce !== 'string' || jwt.claims.nonce !== nonce) throw new IdpError('E_IDP_NONCE')
    if (!str(jwt.claims.sub, 512)) throw new IdpError('E_IDP_SUBJECT')
    return jwt.claims
  }
  catch (err) {
    if (err instanceof JwtError) throw new IdpError('E_IDP_TOKEN', err.code)
    throw err
  }
}

/** Échange le code (PKCE) contre les jetons. */
async function exchangeCode(config: OidcConfig, doc: OidcDiscovery, clientSecret: string | null, code: string, verifier: string, redirectUri: string): Promise<{ idToken: string, accessToken: string | null }> {
  const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier })
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' }
  if (clientSecret && doc.token_auth === 'client_secret_basic') {
    const enc = (v: string) => encodeURIComponent(v).replace(/%20/g, '+')
    headers.authorization = `Basic ${Buffer.from(`${enc(config.client_id)}:${enc(clientSecret)}`).toString('base64')}`
  }
  else {
    form.set('client_id', config.client_id)
    if (clientSecret) form.set('client_secret', clientSecret)
  }
  const { status, data } = await idpJson(doc.token_endpoint, { method: 'POST', headers, body: form.toString(), ca: config.ca })
  if (status !== 200) throw new IdpError('E_IDP_TOKEN', `HTTP_${status}`)
  const idToken = str(data.id_token, 16_384)
  if (!idToken) throw new IdpError('E_IDP_TOKEN', 'NO_ID_TOKEN')
  const tokenType = typeof data.token_type === 'string' ? data.token_type.toLowerCase() : null
  return { idToken, accessToken: tokenType === 'bearer' ? str(data.access_token, 16_384) : null }
}

async function userinfoGroups(config: OidcConfig, doc: OidcDiscovery, accessToken: string | null, sub: string): Promise<string[] | null> {
  if (!doc.userinfo_endpoint || !accessToken) return null
  const { status, data } = await idpJson(doc.userinfo_endpoint, { headers: { authorization: `Bearer ${accessToken}` }, ca: config.ca })
  if (status !== 200 || data.sub !== sub) return null
  return groupList(claimAt(data, config.groups_claim))
}

export interface OidcComplete {
  code: string
  state: string
  nonce: string
  verifier: string
  redirectUri: string
}

/** Contrat 55 : termine la connexion et rend l'identité. */
export async function oidcComplete(config: OidcConfig, clientSecret: string | null, p: OidcComplete): Promise<ExternalIdentity> {
  if (!/^[\x21-\x7e]{1,2048}$/.test(p.code)) throw new IdpError('E_IDP_STATE')
  const doc = await discover(config)
  const tokens = await exchangeCode(config, doc, clientSecret, p.code, p.verifier, p.redirectUri)
  const claims = await verifyIdToken(config, doc, tokens.idToken, p.nonce)
  const sub = claims.sub as string
  const groups = groupList(claimAt(claims, config.groups_claim)) ?? (await userinfoGroups(config, doc, tokens.accessToken, sub)) ?? []
  const username = str(claimAt(claims, config.username_claim), 256) ?? str(claims.email, 256) ?? sub
  const email = str(claimAt(claims, config.email_claim), 254)
  return {
    subject: sub,
    username,
    email: email && /^[^@\s]{1,128}@[^@\s]{1,125}$/.test(email) ? email : null,
    displayName: str(claimAt(claims, config.name_claim), 128),
    groups,
  }
}

/** Essai sans navigateur : découverte et clés lisibles. La connexion réelle se teste par oidcBegin. */
export async function oidcCheck(config: OidcConfig): Promise<OidcDiscovery> {
  const doc = await discover(config, { force: true })
  await fetchJwks(config, doc.jwks_uri)
  return doc
}
