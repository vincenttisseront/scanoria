// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/critical (viewer) : chemin critique du projet (P1),
// zones du dernier calcul, couverture des index et résultats ouverts les plus
// critiques. Lecture seule.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { requireRole } from '../../../../utils/http'
import { requireProject } from '../../../../projects/guards'
import { criticalView } from '../../../../critical/view'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  return await criticalView(pool, project.id)
})
