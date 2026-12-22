// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/fix-prompt (viewer) : prompt de correction des problèmes
// « À corriger » d'une analyse (1.4.14). Refusé pour un projet « aucun envoi à
// l'IA ». Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { scanIdParam } from '../../../scans/api'
import { scanPrompt } from '../../../findings/fix-prompt'
import { sendFixPrompt } from '../../../findings/fix-prompt-http'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = scanIdParam(getRouterParam(event, 'id'))
  return sendFixPrompt(event, { type: 'scan', id }, locale => scanPrompt(getPool(), id, locale))
})
