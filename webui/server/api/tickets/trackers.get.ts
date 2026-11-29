// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/tickets/trackers (admin) : gestionnaires de tickets (H9). Celui de
// chaque forge connue est créé d'office ; les instances Jira sont déclarées.
// Jamais le jeton : son indice et sa date de rotation seulement.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { listTrackers } from '../../tickets/trackers'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  return { items: await listTrackers(getPool()) }
})
