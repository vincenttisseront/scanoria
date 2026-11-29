// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/assistant (viewer) : l'assistant est-il disponible ? Sans
// connecteur IA, le panneau est masqué et rien d'autre ne change (I21).

import { defineEventHandler } from 'h3'
import { requireRole } from '../../utils/http'
import { connectorEnabled } from '../../ai/enqueue'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return { enabled: await connectorEnabled() }
})
