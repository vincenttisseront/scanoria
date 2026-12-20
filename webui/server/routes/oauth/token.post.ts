// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /oauth/token (1.4.4, M6) : échange du code (PKCE S256) et
// rafraîchissement avec rotation. Clients publics : aucun secret.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { writeAudit } from '../../utils/audit'
import { clientAddress } from '../../utils/http'
import { getMcpSettings } from '../../mcp/settings'
import { mcpAudiences } from '../../mcp/http'
import { OAuthError, exchangeCode, oauthTransaction, purgeOAuth, refreshTokens } from '../../mcp/oauth'
import { limited, oauthErrorResponse, oauthJson, readForm, tokenLimiter } from '../../mcp/oauth-http'

export default defineEventHandler(async (event) => {
  const tooMany = limited(event, tokenLimiter)
  if (tooMany) return tooMany
  const db = getPool()
  try {
    const settings = await getMcpSettings(db)
    if (!settings.enabled) throw new OAuthError('access_denied', 'the MCP endpoint is disabled', 403)
    const p = await readForm(event)
    const audiences = await mcpAudiences(event, settings)
    await purgeOAuth(db).catch(e => console.error('oauth: purge failed:', e instanceof Error ? e.message : e))
    if (p.grant_type === 'authorization_code') {
      const r = await oauthTransaction(db, c => exchangeCode(c, p, audiences))
      await writeAudit(db, {
        actor: { type: 'anonymous', ip: clientAddress(event) },
        action: 'mcp.oauth-token', outcome: 'success', targetType: 'mcp-token', targetId: r.grantId,
        details: { user_id: r.userId, client_id: r.clientId, scope: r.response.scope },
      })
      return oauthJson(event, 200, r.response)
    }
    if (p.grant_type === 'refresh_token') return oauthJson(event, 200, await oauthTransaction(db, c => refreshTokens(c, p, audiences)))
    throw new OAuthError('unsupported_grant_type', 'grant_type must be authorization_code or refresh_token')
  }
  catch (err) {
    return oauthErrorResponse(event, err)
  }
})
