// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/account/mcp-tokens/:id (1.4.0, M2) : révoque un de ses propres jetons.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, clientAddress, requireRole } from '../../../utils/http'
import { writeAudit } from '../../../utils/audit'
import { revokeMcpToken } from '../../../mcp/tokens'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const id = (getRouterParam(event, 'id') ?? '').toLowerCase()
  const db = getPool()
  if (!(await revokeMcpToken(db, id, auth.user.id, { ownerId: auth.user.id }))) throw apiError(404, 'E_NOT_FOUND')
  await writeAudit(db, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'mcp.token-revoke', outcome: 'success', targetType: 'mcp-token', targetId: id, details: {},
  })
  return { ok: true }
})
