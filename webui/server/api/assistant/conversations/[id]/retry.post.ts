// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/assistant/conversations/:id/retry (viewer, auteur seulement) :
// nouvel essai de la dernière question restée sans réponse.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { assistantCall, assistantRoute } from '../../../../assistant/http'
import { retryQuestion } from '../../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user, id } = assistantRoute(event)
  const r = await assistantCall(() => retryQuestion(getPool(), user, id))
  setResponseStatus(event, 202)
  return r
})
