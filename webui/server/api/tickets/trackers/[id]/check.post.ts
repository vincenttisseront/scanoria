// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/tickets/trackers/:id/check (admin) : vérifie l'accès (lecture
// seule) ; réussie, elle lève le « droit manquant ». Audit tickets.tracker-check.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { requireRole } from '../../../../utils/http'
import { uuidParam } from '../../../../gates/http'
import { checkTracker } from '../../../../tickets/trackers'
import { trackerCall, userActor } from '../../../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  return trackerCall(() => checkTracker(getPool(), id, userActor(event, auth.user)))
})
