// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /oauth/authorize (1.4.4, M6) : début du parcours OAuth. La demande est
// validée puis gardée 10 minutes ; le navigateur part vers la page de
// consentement de la console (/oauth/consent), qui demande la connexion si
// besoin. Client ou adresse de redirection invalide : la page de consentement
// affiche l'erreur, jamais de redirection vers une adresse non vérifiée.

import { defineEventHandler, getQuery, sendRedirect, setHeader } from 'h3'
import { getPool } from '../../utils/db'
import { getMcpSettings } from '../../mcp/settings'
import { mcpAudiences, oauthIssuer } from '../../mcp/http'
import { OAuthError, RedirectableError, checkAuthorize, clientRedirect, createAuthRequest, purgeOAuth, type AuthorizeParams } from '../../mcp/oauth'
import { authorizeLimiter } from '../../mcp/oauth-http'
import { clientAddress } from '../../utils/http'

const KEYS = ['response_type', 'client_id', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'state', 'scope', 'resource'] as const

const consentError = (code: string) => `/oauth/consent?error=${code}`

export default defineEventHandler(async (event) => {
  setHeader(event, 'cache-control', 'no-store')
  const ip = clientAddress(event) ?? 'unknown'
  if (!authorizeLimiter.hit(ip)) return sendRedirect(event, consentError('E_RATE_LIMITED'), 302)
  const db = getPool()
  const settings = await getMcpSettings(db)
  if (!settings.enabled) return sendRedirect(event, consentError('E_MCP_DISABLED'), 302)
  const query = getQuery(event)
  const q: AuthorizeParams = {}
  for (const k of KEYS) {
    const v = query[k]
    // Paramètre répété : refusé (RFC 6749 § 3.1).
    if (Array.isArray(v)) return sendRedirect(event, consentError('E_OAUTH_REQUEST'), 302)
    if (typeof v === 'string' && v !== '') q[k] = v
  }
  await purgeOAuth(db).catch(e => console.error('oauth: purge failed:', e instanceof Error ? e.message : e))
  const issuer = await oauthIssuer(event)
  try {
    const a = await checkAuthorize(db, q, await mcpAudiences(event, settings))
    const id = await createAuthRequest(db, { ...a, state: q.state, code_challenge: q.code_challenge!, issuer })
    return sendRedirect(event, `/oauth/consent?request=${id}`, 302)
  }
  catch (err) {
    if (err instanceof RedirectableError) {
      return sendRedirect(event, clientRedirect(q.redirect_uri!, { error: err.error, error_description: err.description, state: q.state }, issuer), 302)
    }
    if (err instanceof OAuthError) return sendRedirect(event, consentError(err.error === 'invalid_client' ? 'E_OAUTH_CLIENT' : 'E_OAUTH_REQUEST'), 302)
    throw err
  }
})
