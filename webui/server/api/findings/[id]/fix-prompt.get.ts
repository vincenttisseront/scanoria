// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/:id/fix-prompt (viewer) : prompt de correction d'un
// résultat (1.4.14). Refusé pour un projet « aucun envoi à l'IA ». Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { findingPrompt } from '../../../findings/fix-prompt'
import { sendFixPrompt } from '../../../findings/fix-prompt-http'
import { uuidParam } from '../../../findings/schemas'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  return sendFixPrompt(event, { type: 'finding', id }, locale => findingPrompt(getPool(), id, locale))
})
