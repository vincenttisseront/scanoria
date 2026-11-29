// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/dast/targets/:id (viewer) : une cible, sans la valeur de son authentification.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { getDastTarget } from '../../../dast/targets'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const target = await getDastTarget(getPool(), getRouterParam(event, 'id') ?? '')
  if (!target) throw apiError(404, 'E_NOT_FOUND')
  return { target }
})
