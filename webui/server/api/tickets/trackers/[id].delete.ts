// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/tickets/trackers/:id (admin) : retire une instance Jira
// qu'aucun projet ne désigne (409 sinon, et toujours pour une forge). Les
// tickets distants restent ; leurs liens locaux disparaissent avec elle.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { deleteTracker } from '../../../tickets/trackers'
import { trackerCall, userActor } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  await trackerCall(() => deleteTracker(getPool(), id, userActor(event, auth.user)))
  setResponseStatus(event, 204)
  return null
})
