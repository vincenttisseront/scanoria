// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/assistant/conversations/:id/messages (viewer, auteur seulement) :
// question suivante. 409 E_PRECONDITION (pending) tant que la précédente
// attend sa réponse.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { assistantCall, assistantRoute } from '../../../../assistant/http'
import { askQuestion, QuestionBody } from '../../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user, id } = assistantRoute(event)
  const body = await readValidated(event, QuestionBody)
  const r = await assistantCall(() => askQuestion(getPool(), user, id, body.question))
  setResponseStatus(event, 202)
  return r
})
