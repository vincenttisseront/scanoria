// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.4 (M6) : aides HTTP communes aux routes du serveur d'autorisation OAuth
// (/oauth/*, hors de /api : ni session, ni CSRF ; clients publics).

import { getHeader, readRawBody, setHeader, setResponseStatus, type H3Event } from 'h3'
import { FixedWindowLimiter } from '../utils/ratelimit'
import { clientAddress } from '../utils/http'
import { OAuthError } from './oauth'

export const authorizeLimiter = new FixedWindowLimiter(60, 10 * 60_000)
export const tokenLimiter = new FixedWindowLimiter(120, 60_000)
export const registerLimiter = new FixedWindowLimiter(20, 60 * 60_000)
export const revokeLimiter = new FixedWindowLimiter(60, 60_000)
const MAX_FORM = 8 * 1024

export function oauthJson(event: H3Event, status: number, body: unknown): string {
  setResponseStatus(event, status)
  setHeader(event, 'content-type', 'application/json')
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'pragma', 'no-cache')
  return JSON.stringify(body)
}

/** Réponse d'erreur OAuth (RFC 6749 § 5.2) ; toute autre erreur est relancée. */
export function oauthErrorResponse(event: H3Event, err: unknown): string {
  if (err instanceof OAuthError) {
    return oauthJson(event, err.status, { error: err.error, error_description: err.description })
  }
  throw err
}

/** Limite par adresse ; rend une réponse 429 si elle est dépassée. */
export function limited(event: H3Event, limiter: FixedWindowLimiter): string | null {
  const ip = clientAddress(event) ?? 'unknown'
  if (limiter.hit(ip)) return null
  setHeader(event, 'retry-after', limiter.retryAfterSeconds(ip))
  return oauthJson(event, 429, { error: 'temporarily_unavailable', error_description: 'too many requests' })
}

/** Corps application/x-www-form-urlencoded ; un paramètre répété est refusé (RFC 6749 § 3.1). */
export async function readForm(event: H3Event): Promise<Record<string, string>> {
  const type = getHeader(event, 'content-type') ?? ''
  if (!/^application\/x-www-form-urlencoded\b/i.test(type)) throw new OAuthError('invalid_request', 'body must be application/x-www-form-urlencoded')
  if (Number(getHeader(event, 'content-length') ?? 0) > MAX_FORM) throw new OAuthError('invalid_request', 'request too large')
  const raw = (await readRawBody(event, 'utf8')) ?? ''
  if (Buffer.byteLength(raw, 'utf8') > MAX_FORM) throw new OAuthError('invalid_request', 'request too large')
  const out: Record<string, string> = {}
  const seen = new Set<string>()
  for (const [k, v] of new URLSearchParams(raw)) {
    if (seen.has(k)) throw new OAuthError('invalid_request', `repeated parameter: ${k.slice(0, 40)}`)
    seen.add(k)
    if (v !== '') out[k] = v
  }
  return out
}
