// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/sanitizers (viewer) : fonctions de protection demandées et validées (Q7), et,
// pour un projet, celles que ses faux positifs suggèrent.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { MIN_FALSE_POSITIVES, listSanitizers, suggestSanitizers } from '../../findings/sanitizers'

const querySchema = z.strictObject({ project_id: z.string().uuid().optional() })

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const projectId = queryValidated(event, querySchema).project_id ?? null
  const db = getPool()
  const [items, suggestions] = await Promise.all([listSanitizers(db, projectId), projectId ? suggestSanitizers(db, projectId) : []])
  return { min_false_positives: MIN_FALSE_POSITIVES, items, suggestions }
})
