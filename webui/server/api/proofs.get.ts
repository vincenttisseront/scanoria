// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/proofs (viewer) : défauts du code constatés aussi sur l'application
// en ligne (Q10), et ce qui empêche de prouver dans chaque projet.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../utils/db'
import { queryValidated, requireRole } from '../utils/http'
import { proofOverview } from '../findings/proofs'

const querySchema = z.strictObject({ project_id: z.string().uuid().optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return proofOverview(getPool(), queryValidated(event, querySchema).project_id ?? null)
})
