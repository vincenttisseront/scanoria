// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/forge-alerts (viewer) : 1.3.5 (W11), alertes de
// sécurité ouvertes de la forge du projet (Dependabot, GitLab), lues en
// lecture seule toutes les 6 heures, et pour chacune si un résultat non
// corrigé de Scanoria cite le même avis. Une alerte vue par la forge seule
// est un trou de couverture, jamais un résultat du verdict.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { requireProject } from '../../../projects/guards'
import { projectForgeAlerts } from '../../../forges/alerts'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  return projectForgeAlerts(pool, project.id)
})
