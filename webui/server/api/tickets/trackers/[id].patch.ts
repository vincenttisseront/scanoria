// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/tickets/trackers/:id (admin) : active ou désactive un
// gestionnaire ; pour Jira, renomme, change le type de ticket ou fait tourner
// le jeton (ce qui lève un « droit manquant »). Audit tickets.tracker-update.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { updateTracker } from '../../../tickets/trackers'
import { trackerPatchSchema } from '../../../tickets/schemas'
import { publicTracker, trackerCall, userActor } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  const body = await readValidated(event, trackerPatchSchema)
  return publicTracker(await trackerCall(() => updateTracker(getPool(), id, body, userActor(event, auth.user))))
})
