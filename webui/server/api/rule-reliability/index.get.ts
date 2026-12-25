// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/rule-reliability (viewer) : fiabilité mesurée par outil et par règle
// (Q9), et règles mises de côté. ?project_id= limite à un projet.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { listDemotions, MIN_JUDGED, ruleReliability } from '../../findings/rule-reliability'

const querySchema = z.strictObject({ project_id: z.string().uuid().optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const projectId = queryValidated(event, querySchema).project_id ?? null
  const db = getPool()
  const [measure, demotions] = await Promise.all([ruleReliability(db, projectId), listDemotions(db, projectId)])
  return { min_judged: MIN_JUDGED, ...measure, demotions }
})
