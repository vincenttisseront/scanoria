// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/code-coverage (viewer) : langages réellement couverts, règles par type de
// faille et défauts témoins, pour un projet ou pour tous les projets actifs (Q2).

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { codeCoverage } from '../findings/code-coverage'
import { getPool } from '../utils/db'
import { queryValidated, requireRole } from '../utils/http'

const querySchema = z.strictObject({ project_id: z.string().uuid().optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return { projects: await codeCoverage(getPool(), queryValidated(event, querySchema).project_id ?? null) }
})
