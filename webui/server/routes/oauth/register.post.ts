// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /oauth/register (1.4.4, M6) : enregistrement dynamique (RFC 7591), gardé
// pour les clients qui ne savent pas encore utiliser un document de
// métadonnées (CIMD). Toujours un client public ; un client jamais utilisé est
// retiré au bout d'un jour.

import { defineEventHandler, getHeader, readRawBody } from 'h3'
import { getPool } from '../../utils/db'
import { getMcpSettings } from '../../mcp/settings'
import { OAuthError, registerClient } from '../../mcp/oauth'
import { limited, oauthErrorResponse, oauthJson, registerLimiter } from '../../mcp/oauth-http'

const MAX_BODY = 16 * 1024

export default defineEventHandler(async (event) => {
  const tooMany = limited(event, registerLimiter)
  if (tooMany) return tooMany
  const db = getPool()
  try {
    if (!(await getMcpSettings(db)).enabled) throw new OAuthError('access_denied', 'the MCP endpoint is disabled', 403)
    if (!/^application\/json\b/i.test(getHeader(event, 'content-type') ?? '')) throw new OAuthError('invalid_client_metadata', 'body must be application/json')
    if (Number(getHeader(event, 'content-length') ?? 0) > MAX_BODY) throw new OAuthError('invalid_client_metadata', 'request too large')
    const raw = (await readRawBody(event, 'utf8')) ?? ''
    if (Buffer.byteLength(raw, 'utf8') > MAX_BODY) throw new OAuthError('invalid_client_metadata', 'request too large')
    let body: unknown
    try {
      body = JSON.parse(raw)
    }
    catch {
      throw new OAuthError('invalid_client_metadata', 'invalid JSON')
    }
    return oauthJson(event, 201, await registerClient(db, body))
  }
  catch (err) {
    return oauthErrorResponse(event, err)
  }
})
