// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/tickets/trackers (admin) {kind: 'jira', name, base_url, token,
// issue_type?, locale?} : déclare une instance Jira (HTTPS seulement, jeton
// chiffré en base). Audit tickets.tracker-create, sans le jeton.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { readValidated, requireRole } from '../../utils/http'
import { createJiraTracker } from '../../tickets/trackers'
import { trackerCreateSchema } from '../../tickets/schemas'
import { publicTracker, trackerCall, userActor } from '../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, trackerCreateSchema)
  const row = await trackerCall(() => createJiraTracker(getPool(), body, userActor(event, auth.user)))
  setResponseStatus(event, 201)
  return publicTracker(row)
})
