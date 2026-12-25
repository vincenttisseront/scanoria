// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/ai/counter-review (viewer) : demande les deux lectures d'un
// résultat (Q8). Comme pour une explication, rien n'est décidé ni modifié.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { apiError, readValidated, requireRole } from '../../utils/http'
import { CounterQuery, requestCounterReview } from '../../ai/counter-review'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const r = await requestCounterReview(getPool(), await readValidated(event, CounterQuery), auth.user.id, auth.user.locale)
  if (!r.found) throw apiError(404, 'E_NOT_FOUND')
  setResponseStatus(event, r.task_ids.length ? 202 : 200)
  return { task_ids: r.task_ids }
})
