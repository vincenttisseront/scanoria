// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/variants (viewer) : résultats confirmés et nombre de leurs variantes
// encore à traiter (Q3). ?project_id= limite les résultats confirmés à un projet.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { listVariantOrigins } from '../../findings/variants'

const querySchema = z.strictObject({ project_id: z.string().uuid().optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return listVariantOrigins(getPool(), queryValidated(event, querySchema).project_id ?? null)
})
