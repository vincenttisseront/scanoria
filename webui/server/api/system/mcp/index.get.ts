// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/system/mcp (1.4.0, M8, admin) : interrupteur global, jetons MCP de
// tous les utilisateurs et journal des appels (sans contenu).

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { listMcpTokens } from '../../../mcp/tokens'
import { CALLS_RETENTION_DAYS, getMcpSettings, recentMcpCalls } from '../../../mcp/settings'
import { mcpEndpoint } from '../../../mcp/http'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const db = getPool()
  const [settings, tokens, calls] = await Promise.all([getMcpSettings(db), listMcpTokens(db), recentMcpCalls(db, { limit: 200 })])
  return { ...settings, endpoint: await mcpEndpoint(event), tokens, calls, calls_retention_days: CALLS_RETENTION_DAYS }
})
