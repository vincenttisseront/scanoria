// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/:id/fix (viewer) : correctif IA du résultat (I4) : état
// de la proposition, de la vérification et de la PR brouillon.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { findingFix } from '../../../remediation/view'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const exists = await getPool().query('SELECT 1 FROM findings WHERE id = $1', [id])
  if (!exists.rowCount) throw apiError(404, 'E_NOT_FOUND')
  return findingFix(getPool(), id)
})
