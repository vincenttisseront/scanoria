// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/rule-reliability/demotions (operator ; admin pour toute l'appliance) :
// met une règle d'outil de côté, avec un motif et une date de fin. Les résultats
// quittent « À corriger » ; le verdict ne change pas. Audité.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool, withTransaction } from '../../../utils/db'
import { clientAddress, readValidated, requireRole } from '../../../utils/http'
import { createDemotion, demotionSchema } from '../../../findings/rule-reliability'
import { demotionHttpError } from '../../../findings/rule-reliability-http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const body = await readValidated(event, demotionSchema)
  const pool = getPool()
  const user = { id: auth.user.id, username: auth.user.username, role: auth.user.role, ip: clientAddress(event) }
  try {
    const row = await withTransaction(pool, db => createDemotion(db, body, user))
    setResponseStatus(event, 201)
    return row
  }
  catch (err) {
    throw await demotionHttpError(err, pool, user, 'rule-demotion.create', { tool: body.tool, rule_id: body.rule_id, project_id: body.project_id })
  }
})
