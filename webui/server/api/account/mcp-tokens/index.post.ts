// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/account/mcp-tokens (1.4.0, M2) : crée un jeton MCP personnel. La
// valeur n'est rendue qu'ici, une fois ; l'audit n'en garde que le préfixe.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool, withTransaction } from '../../../utils/db'
import { clientAddress, readValidated, requireRole } from '../../../utils/http'
import { writeAudit } from '../../../utils/audit'
import { createMcpToken, mcpTokenCreateSchema } from '../../../mcp/tokens'
import { mapMcpError, mcpEndpoint } from '../../../mcp/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const body = await readValidated(event, mcpTokenCreateSchema)
  const db = getPool()
  try {
    const r = await withTransaction(db, c => createMcpToken(c, auth.user.id, body))
    await writeAudit(db, {
      actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
      action: 'mcp.token-create', outcome: 'success', targetType: 'mcp-token', targetId: r.view.id,
      details: { name: r.view.name, prefix: r.view.prefix, scopes: r.view.scopes, project_ids: r.view.project_ids, expires_at: r.view.expires_at },
    })
    setResponseStatus(event, 201)
    return { token: r.token, item: r.view, endpoint: await mcpEndpoint(event) }
  }
  catch (err) {
    mapMcpError(err)
  }
})
