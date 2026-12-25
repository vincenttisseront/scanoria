// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/applications/:id (viewer) : une application en ligne, l'accès de
// chaque module à son dernier test et l'historique des tests (1.6.0).

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { getApplication } from '../../../online/applications'

export default defineEventHandler(async (event) => {
  const { user } = requireRole(event, 'viewer')
  const detail = await getApplication(getPool(), getRouterParam(event, 'id') ?? '', user.role !== 'viewer')
  if (!detail) throw apiError(404, 'E_NOT_FOUND')
  return detail
})
