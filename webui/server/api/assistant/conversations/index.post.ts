// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/assistant/conversations (viewer) : nouvelle conversation et sa
// première question, dans le contexte d'une page (projet, analyse,
// résultat) ou en mode global ou documentation (I21). 202 : la réponse
// arrive par le flux. 409 E_PRECONDITION : projet « aucun envoi à l'IA » ou
// archivé ; 503 E_UNAVAILABLE : connecteur IA absent.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { assistantCall, assistantRoute } from '../../../assistant/http'
import { NewConversationBody, startConversation } from '../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user } = assistantRoute(event)
  const body = await readValidated(event, NewConversationBody)
  const r = await assistantCall(() => startConversation(getPool(), user, body))
  setResponseStatus(event, 202)
  return r
})
