// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/ai/counter-review?subject_id= (viewer) : contre-expertise d'un
// résultat (Q8), à la forme de /api/ai/output. Rien sans connecteur.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { apiError, queryValidated, requireRole } from '../../utils/http'
import { counterReview, CounterQuery } from '../../ai/counter-review'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const r = await counterReview(getPool(), queryValidated(event, CounterQuery), auth.user.locale, auth.user.id)
  if (!r) throw apiError(404, 'E_NOT_FOUND')
  return r
})
