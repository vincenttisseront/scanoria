// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/sanitizers/:id/decision (admin, compte humain) : valide ou refuse une demande, avec un motif. Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { apiError, readValidated, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { decideSanitizer, sanitizerDecisionSchema } from '../../../findings/sanitizers'
import { sanitizerWrite } from '../../../findings/sanitizers-http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const body = await readValidated(event, sanitizerDecisionSchema)
  return sanitizerWrite(event, auth, 'sanitizer.decide', id, (db, user) => decideSanitizer(db, id, body, user))
})
