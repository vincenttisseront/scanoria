// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/ai/queue (operator) : file IA expliquée pour la bannière de la
// page Santé (tâches en attente par classe, tâche en cours, suivantes, durée
// estimée). Aucun contenu de tâche : types, classes et dates seulement.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { aiQueueOverview } from '../../ai/queue'
import { connectorEnabled } from '../../ai/enqueue'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  return await aiQueueOverview(getPool(), { enabled: await connectorEnabled() })
})
