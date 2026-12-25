// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/ai/counter-reviews (viewer) : résultats ouverts qui ont une
// contre-expertise (Q8), les désaccords d'abord. Filtres : projet, conclusion.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { CounterListQuery, listCounterReviews } from '../../ai/counter-review'

export default defineEventHandler((event) => {
  const auth = requireRole(event, 'viewer')
  return listCounterReviews(getPool(), queryValidated(event, CounterListQuery), auth.user.locale)
})
