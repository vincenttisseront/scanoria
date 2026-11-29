// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/remediations (viewer) : PR de remédiation du projet,
// Renovate (H8) et correctifs IA vérifiés (I4), avec leur état.

import { defineEventHandler, getQuery, getRouterParam } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { apiError, requireRole } from '../../../../utils/http'
import { requireProject } from '../../../../projects/guards'
import { listRemediations } from '../../../../remediation/view'

const Query = z.strictObject({
  state: z.enum(['proposed', 'verifying', 'verified', 'rejected', 'open', 'merged', 'closed', 'error']).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional(),
})

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  const q = Query.safeParse(getQuery(event))
  if (!q.success) throw apiError(400, 'E_VALIDATION')
  return { remediations: await listRemediations(pool, project.id, { state: q.data.state ?? null, limit: q.data.limit }) }
})
