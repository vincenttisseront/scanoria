// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/rule-reliability/rule?tool=&rule_id=&project_id= (viewer) : derniers
// jugements d'une règle (Q9) et dossier commun de ses faux positifs.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { demotionScopeSchema, ruleJudgements } from '../../findings/rule-reliability'

const querySchema = demotionScopeSchema.extend({ project_id: z.string().uuid().optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const q = queryValidated(event, querySchema)
  return ruleJudgements(getPool(), { ...q, project_id: q.project_id ?? null })
})
