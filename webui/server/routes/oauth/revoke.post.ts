// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /oauth/revoke (1.4.4, M6) : révocation par le client (RFC 7009). Le jeton
// présenté fait tomber toute l'autorisation ; la réponse est 200 même pour un
// jeton inconnu.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { revokeToken } from '../../mcp/oauth'
import { limited, oauthErrorResponse, oauthJson, readForm, revokeLimiter } from '../../mcp/oauth-http'

export default defineEventHandler(async (event) => {
  const tooMany = limited(event, revokeLimiter)
  if (tooMany) return tooMany
  try {
    const p = await readForm(event)
    await revokeToken(getPool(), p.token, p.client_id)
    return oauthJson(event, 200, {})
  }
  catch (err) {
    return oauthErrorResponse(event, err)
  }
})
