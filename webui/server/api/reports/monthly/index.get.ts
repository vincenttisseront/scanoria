// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/reports/monthly (lecture) : rapports mensuels (F10, I20).

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { queryValidated, requireRole } from '../../../utils/http'
import { listReports, ReportsQuery } from '../../../reports/api'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return { reports: await listReports(getPool(), queryValidated(event, ReportsQuery)) }
})
