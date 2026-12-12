// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/:id/advisories (viewer) : historique des avis du résultat
// (publication, modification, retrait par la source) lu dans les changements
// de la base OSV (1.3.0, W15). Lecture seule.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { findingAdvisories } from '../../../findings/advisories'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const out = await findingAdvisories(getPool(), id)
  if (!out) throw apiError(404, 'E_NOT_FOUND')
  return out
})
