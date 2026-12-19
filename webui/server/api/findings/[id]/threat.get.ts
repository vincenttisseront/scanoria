// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/:id/threat (viewer) : menace réelle du résultat (1.3.1, W2,
// W4, W7, W14) : maturité d'exploitation, indice de menace et ses facteurs,
// données de chaque source par identifiant, sources consultées. Lecture seule.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { findingThreat } from '../../../findings/threat'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const out = await findingThreat(getPool(), id)
  if (!out) throw apiError(404, 'E_NOT_FOUND')
  return out
})
