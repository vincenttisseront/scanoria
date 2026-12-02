// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/trend?days=30 (viewer) : résultats ouverts par projet à la
// fin de chaque jour (tous, et dont critiques ou élevés), pour le tableau de bord.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { findingTrends } from '../../findings/overview'
import { findingTrendQuerySchema } from '../../findings/schemas'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const { days } = queryValidated(event, findingTrendQuerySchema)
  return findingTrends(getPool(), days)
})
