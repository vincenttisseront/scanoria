// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/variants/:id (viewer) : variantes d'un résultat confirmé (Q3), dans
// son projet puis dans les autres (métadonnées seulement, jamais le code).

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../utils/db'
import { apiError, requireRole } from '../../utils/http'
import { uuidParam } from '../../findings/schemas'
import { variantsOf } from '../../findings/variants'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  const r = id ? await variantsOf(getPool(), id) : null
  if (!r) throw apiError(404, 'E_NOT_FOUND')
  return r
})
