// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/rule-reliability/demotions/simulate (operator) : résultats qui
// quitteraient « À corriger » si la règle était mise de côté. Rien n'est écrit.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { demotionScopeSchema, simulateDemotion } from '../../../findings/rule-reliability'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  return simulateDemotion(getPool(), await readValidated(event, demotionScopeSchema))
})
