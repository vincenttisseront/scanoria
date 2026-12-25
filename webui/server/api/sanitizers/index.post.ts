// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/sanitizers (operator) : déclare une fonction de protection. Validée d'emblée
// par un administrateur humain, sinon demandée. Audité.

import { defineEventHandler, setResponseStatus } from 'h3'
import { readValidated, requireRole } from '../../utils/http'
import { createSanitizer, sanitizerSchema } from '../../findings/sanitizers'
import { sanitizerWrite } from '../../findings/sanitizers-http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const body = await readValidated(event, sanitizerSchema)
  const row = await sanitizerWrite(event, auth, 'sanitizer.create', null, (db, user) => createSanitizer(db, body, user))
  setResponseStatus(event, 201)
  return row
})
