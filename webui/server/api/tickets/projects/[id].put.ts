// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/tickets/projects/:id (admin) {tracker_id, project_key,
// min_severity} : gestionnaire du projet (null : sa forge), clé Jira ou autre
// dépôt de la même forge, gravité minimale (off : aucun ticket automatique).
// Audit tickets.project-settings.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { setProjectTicketSettings } from '../../../tickets/trackers'
import { projectTicketSchema } from '../../../tickets/schemas'
import { projectTicketView, trackerCall, userActor } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  const body = await readValidated(event, projectTicketSchema)
  const pool = getPool()
  await trackerCall(() => setProjectTicketSettings(pool, id, body, userActor(event, auth.user)))
  return projectTicketView(pool, id)
})
