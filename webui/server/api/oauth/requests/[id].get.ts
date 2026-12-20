// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/oauth/requests/:id (1.4.4, M6) : demande d'autorisation OAuth en
// attente, pour la page de consentement. Tout utilisateur connecté.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { getMcpSettings } from '../../../mcp/settings'
import { mcpEndpoint } from '../../../mcp/http'
import { getPendingRequest } from '../../../mcp/oauth'
import { DEFAULT_DAYS, MAX_DAYS } from '../../../mcp/tokens'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const db = getPool()
  if (!(await getMcpSettings(db)).enabled) throw apiError(409, 'E_PRECONDITION', { reason: 'E_MCP_DISABLED' })
  const item = await getPendingRequest(db, getRouterParam(event, 'id') ?? '')
  if (!item) throw apiError(404, 'E_NOT_FOUND')
  return {
    item,
    role: auth.user.role,
    endpoint: await mcpEndpoint(event),
    default_days: DEFAULT_DAYS,
    max_days: MAX_DAYS,
  }
})
