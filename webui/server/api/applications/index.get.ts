// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/applications (viewer) : applications en ligne et leur dernier test (1.6.0).

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { listApplications } from '../../online/applications'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return { items: await listApplications(getPool()) }
})
