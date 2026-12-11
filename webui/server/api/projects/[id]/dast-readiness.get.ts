// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/dast-readiness?profile=<slug> (operator) : 1.1.40,
// préparation du DAST au lancement d'une analyse (modale de lancement) :
// modules DAST installés et leurs contraintes, cibles actives du projet,
// connecteur IA. La modale y lit ce qui manque à chaque module et le demande.

import { defineEventHandler, getRouterParam } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../utils/db'
import { apiError, queryValidated, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { SLUG_RE } from '#shared/analysis'
import { dastReadiness } from '../../../dast/readiness'

const query = z.object({ profile: z.string().regex(SLUG_RE).optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  const projectId = uuidParam(getRouterParam(event, 'id'))
  const q = queryValidated(event, query)
  const pool = getPool()
  const p = await pool.query('SELECT 1 FROM projects WHERE id = $1', [projectId])
  if (!p.rowCount) throw apiError(404, 'E_NOT_FOUND')
  return await dastReadiness(pool, projectId, q.profile ?? null)
})
