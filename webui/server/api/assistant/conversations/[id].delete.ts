// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/assistant/conversations/:id (viewer, auteur seulement) : la
// conversation est effacée, et le contexte de ses tâches IA vidé.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { assistantCall, assistantRoute } from '../../../assistant/http'
import { deleteConversation } from '../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user, id } = assistantRoute(event)
  await assistantCall(() => deleteConversation(getPool(), user, id))
  setResponseStatus(event, 204)
  return null
})
