// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/auth/oidc/{id}/start?next=/chemin (public) : renvoie le navigateur
// vers le fournisseur OIDC actif (code d'autorisation, PKCE, state, nonce).
// Même limitation par adresse que le formulaire de connexion. Fournisseur
// inconnu, désactivé ou injoignable : retour à la page de connexion.

import { defineEventHandler, getQuery, getRouterParam, sendRedirect, setHeader } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError, clientAddress } from '../../../../utils/http'
import { loginLimiter } from '../../../../utils/ratelimit'
import { writeAudit } from '../../../../utils/audit'
import { IdpError } from '../../../../auth/errors'
import { startOidc } from '../../../../auth/oidc-flow'
import { getProvider } from '../../../../auth/store'

export default defineEventHandler(async (event) => {
  const ip = clientAddress(event)
  const key = ip ?? 'unknown'
  if (!loginLimiter.hit(key)) {
    setHeader(event, 'retry-after', loginLimiter.retryAfterSeconds(key))
    throw apiError(429, 'E_RATE_LIMITED')
  }
  const pool = getPool()
  const provider = await getProvider(pool, getRouterParam(event, 'id') ?? '')
  try {
    if (!provider) throw new IdpError('E_IDP_DISABLED')
    return sendRedirect(event, await startOidc(event, provider, { mode: 'login', next: getQuery(event).next }), 302)
  }
  catch (err) {
    const code = err instanceof IdpError ? err.code : 'E_IDP_RESPONSE'
    await writeAudit(pool, {
      actor: { type: 'anonymous', ip: ip ?? null }, action: 'auth.login', outcome: 'failure',
      targetType: 'auth-provider', targetId: provider?.id ?? null, details: { method: 'oidc', provider: provider?.name ?? null, reason: code },
    })
    return sendRedirect(event, '/login?sso=error', 302)
  }
})
