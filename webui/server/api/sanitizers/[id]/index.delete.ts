// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/sanitizers/:id : retire une fonction (admin) ou sa propre demande (operator). Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { revokeSanitizer } from '../../../findings/sanitizers'
import { sanitizerWrite } from '../../../findings/sanitizers-http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  await sanitizerWrite(event, auth, 'sanitizer.revoke', id, (db, user) => revokeSanitizer(db, id, user))
  return { ok: true }
})
