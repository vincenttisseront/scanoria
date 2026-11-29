// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/assistant/conversations/:id/cancel (viewer, auteur seulement) :
// arrête la réponse en attente ou en cours ; rien n'est enregistré.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../../utils/db'
import { assistantCall, assistantRoute } from '../../../../assistant/http'
import { cancelQuestion } from '../../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user, id } = assistantRoute(event)
  return { cancelled: await assistantCall(() => cancelQuestion(getPool(), user, id)) }
})
