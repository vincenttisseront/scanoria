// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/rule-reliability/demotions/:id (operator ; admin pour toute
// l'appliance) : la règle revient dans « À corriger ». Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool, withTransaction } from '../../../utils/db'
import { apiError, clientAddress, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { revokeDemotion } from '../../../findings/rule-reliability'
import { demotionHttpError } from '../../../findings/rule-reliability-http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const pool = getPool()
  const user = { id: auth.user.id, username: auth.user.username, role: auth.user.role, ip: clientAddress(event) }
  try {
    await withTransaction(pool, db => revokeDemotion(db, id, user))
    return { ok: true }
  }
  catch (err) {
    throw await demotionHttpError(err, pool, user, 'rule-demotion.revoke', { id })
  }
})
