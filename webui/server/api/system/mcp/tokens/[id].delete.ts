// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/system/mcp/tokens/:id (1.4.0, M8, admin) : révoque le jeton MCP
// de n'importe quel utilisateur (départ, perte du poste).

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError, requireRole } from '../../../../utils/http'
import { writeAudit } from '../../../../utils/audit'
import { actorOf } from '../../../../notify/http'
import { getMcpToken, revokeMcpToken } from '../../../../mcp/tokens'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = (getRouterParam(event, 'id') ?? '').toLowerCase()
  const db = getPool()
  const token = await getMcpToken(db, id)
  if (!token || !(await revokeMcpToken(db, id, auth.user.id))) throw apiError(404, 'E_NOT_FOUND')
  await writeAudit(db, {
    actor: actorOf(event, auth), action: 'mcp.token-revoke', outcome: 'success', targetType: 'mcp-token', targetId: id,
    details: { owner: token.username, prefix: token.prefix },
  })
  return { ok: true }
})
