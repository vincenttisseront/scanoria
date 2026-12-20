// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/oauth/requests/:id/decision (1.4.4, M6) : l'utilisateur connecté
// accepte (portées, projets, durée) ou refuse la demande d'un client OAuth.
// Rend l'adresse vers laquelle le navigateur repart chez le client.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool, withTransaction } from '../../../../utils/db'
import { apiError, clientAddress, readValidated, requireRole } from '../../../../utils/http'
import { writeAudit } from '../../../../utils/audit'
import { getMcpSettings } from '../../../../mcp/settings'
import { ConsentError, ConsentSchema, decideRequest } from '../../../../mcp/oauth'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const body = await readValidated(event, ConsentSchema)
  const db = getPool()
  if (!(await getMcpSettings(db)).enabled) throw apiError(409, 'E_PRECONDITION', { reason: 'E_MCP_DISABLED' })
  const id = getRouterParam(event, 'id') ?? ''
  try {
    const r = await withTransaction(db, c => decideRequest(c, id, { id: auth.user.id, role: auth.user.role }, body))
    await writeAudit(db, {
      actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
      action: 'mcp.oauth-authorize', outcome: body.approve ? 'success' : 'denied', targetType: 'mcp-oauth-request', targetId: id,
      details: {
        client_id: r.client.client_id, client_name: r.client.client_name,
        ...(body.approve ? { scopes: body.scopes, project_ids: body.project_ids, days: body.days } : {}),
      },
    })
    return { redirect: r.redirect }
  }
  catch (err) {
    if (err instanceof ConsentError) {
      if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
      if (err.status === 409) throw apiError(409, 'E_PRECONDITION', { reason: err.code })
      throw apiError(400, 'E_VALIDATION', { reason: err.code })
    }
    throw err
  }
})
