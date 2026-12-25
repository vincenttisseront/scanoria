// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/applications/:id/changes?scan_id= (viewer) : écarts d'un test avec le précédent (1.6.2, T2).

import { defineEventHandler, getRouterParam, getValidatedQuery } from 'h3'
import { z } from 'zod'
import { uuidSchema } from '#shared/schemas'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { changesOf } from '../../../online/changes'

const query = z.object({ scan_id: uuidSchema })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const q = await getValidatedQuery(event, v => query.safeParse(v))
  if (!q.success) throw apiError(400, 'E_VALIDATION')
  const changes = await changesOf(getPool(), getRouterParam(event, 'id') ?? '', q.data.scan_id)
  if (!changes) throw apiError(404, 'E_NOT_FOUND')
  return changes
})
