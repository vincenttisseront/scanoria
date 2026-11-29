// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/deploy/targets/:id/recette (administrateur humain, session
// seulement) : retire la politique de recette ; la cible redevient une CD
// ordinaire. Les cibles éphémères déjà créées gardent leur échéance.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError, clientAddress, requireRole } from '../../../../utils/http'
import { getTarget } from '../../../../deploy/targets'
import { removeRecettePolicy } from '../../../../deploy/recette'

export default defineEventHandler(async (event) => {
  if (event.context.apiToken) throw apiError(403, 'E_NOT_HUMAN')
  const auth = requireRole(event, 'admin')
  const pool = getPool()
  const target = await getTarget(pool, getRouterParam(event, 'id') ?? '')
  if (!target) throw apiError(404, 'E_NOT_FOUND')
  await removeRecettePolicy(pool, target, { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) })
  setResponseStatus(event, 204)
  return null
})
