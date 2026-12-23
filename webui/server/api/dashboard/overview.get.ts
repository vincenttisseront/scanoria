// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/dashboard/overview (viewer) : chiffres clés du tableau de bord
// (résultats à corriger par gravité, projets par dernier verdict, activité
// des analyses), projets les plus exposés et dernières analyses
// (server/dashboard/overview.ts).

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { dashboardOverview } from '../../dashboard/overview'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return dashboardOverview(getPool())
})
