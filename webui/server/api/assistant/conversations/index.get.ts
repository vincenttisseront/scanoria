// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/assistant/conversations (viewer) : conversations de la personne
// seulement, les plus récentes d'abord (I21).

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { assistantRoute } from '../../../assistant/http'
import { listConversations } from '../../../assistant/conversations'

export default defineEventHandler(async (event) => {
  const { user } = assistantRoute(event)
  return { items: await listConversations(getPool(), user) }
})
