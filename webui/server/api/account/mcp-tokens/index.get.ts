// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/account/mcp-tokens (1.4.0, M2) : jetons MCP de la personne connectée,
// adresse du point MCP, état de l'interrupteur et ses derniers appels.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { DEFAULT_DAYS, MAX_DAYS, MCP_SCOPES, listMcpTokens } from '../../../mcp/tokens'
import { getMcpSettings, recentMcpCalls } from '../../../mcp/settings'
import { mcpEndpoint } from '../../../mcp/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const db = getPool()
  const [items, settings, calls] = await Promise.all([
    listMcpTokens(db, { userId: auth.user.id }),
    getMcpSettings(db),
    recentMcpCalls(db, { userId: auth.user.id, limit: 20 }),
  ])
  return {
    items,
    calls,
    enabled: settings.enabled,
    endpoint: await mcpEndpoint(event),
    scopes: MCP_SCOPES,
    default_days: DEFAULT_DAYS,
    max_days: MAX_DAYS,
    // Rôle effectif par MCP : jamais administrateur.
    effective_role: auth.user.role === 'admin' ? 'operator' : auth.user.role,
  }
})
