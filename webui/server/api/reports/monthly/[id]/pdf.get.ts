// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/reports/monthly/:id/pdf (lecture) : PDF du rapport, vérifié contre
// son empreinte avant d'être servi.

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError, requireRole } from '../../../../utils/http'
import { readReportPdf } from '../../../../reports/api'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const r = await readReportPdf(getPool(), getRouterParam(event, 'id') ?? '')
  if (!r) throw apiError(404, 'E_NOT_FOUND')
  setHeader(event, 'content-type', 'application/pdf')
  setHeader(event, 'content-disposition', `attachment; filename="scanoria-${r.slug ?? 'global'}-${r.period}.pdf"`)
  setHeader(event, 'cache-control', 'private, no-store')
  return r.pdf
})
