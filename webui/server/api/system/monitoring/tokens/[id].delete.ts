// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/system/monitoring/tokens/:id (admin) : révoque un jeton metrics
// (refusé dès la requête suivante), tracé dans l'audit.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError, requireRole } from '../../../../utils/http'
import { actorOf } from '../../../../notify/http'
import { revokeToken } from '../../../../metrics/tokens'
import { mapMetricsError } from '../../../../metrics/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = getRouterParam(event, 'id') ?? ''
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)) throw apiError(404, 'E_NOT_FOUND')
  try {
    await revokeToken(getPool(), id, actorOf(event, auth))
    return { revoked: true }
  }
  catch (err) {
    mapMetricsError(err)
  }
})
