// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/dast/targets?project_id=<uuid>&include_removed=true (viewer) :
// cibles DAST autorisées (§ 6.5). Jamais la valeur de l'authentification.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../utils/db'
import { queryValidated, requireRole } from '../../../utils/http'
import { listDastTargets } from '../../../dast/targets'
import { uuidSchema } from '#shared/schemas'

const query = z.object({
  project_id: uuidSchema.optional(),
  include_removed: z.enum(['true', 'false']).optional(),
})

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const q = queryValidated(event, query)
  return { targets: await listDastTargets(getPool(), { projectId: q.project_id, includeRemoved: q.include_removed === 'true' }) }
})
