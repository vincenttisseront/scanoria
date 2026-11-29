// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/assistant/conversations/:id (viewer, auteur seulement) : messages,
// citations revérifiées, modèle et empreinte de chaque réponse, question en attente.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { assistantCall, assistantRoute } from '../../../assistant/http'
import { getConversation } from '../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user, id } = assistantRoute(event)
  return assistantCall(() => getConversation(getPool(), user, id))
})
