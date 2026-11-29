// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/projects/:id/surface/proposals (operator) : redemande les
// propositions de l'IA (I22) pour la dernière cartographie, en priorité
// interactive. 409 sans cartographie, sans connecteur ou pour un projet
// « aucun envoi à l'IA ». Ne déclare jamais de cible.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { writeAudit } from '../../../../utils/audit'
import { apiError, clientAddress, requireRole } from '../../../../utils/http'
import { requireProject } from '../../../../projects/guards'
import { requestProposals } from '../../../../surface'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  const s = await pool.query<{ id: string }>('SELECT id::text FROM attack_surfaces WHERE project_id = $1 ORDER BY created_at DESC, id LIMIT 1', [project.id])
  if (!s.rows[0]) throw apiError(409, 'E_SURFACE_NONE')
  const task = await requestProposals(pool, project.id, s.rows[0].id, { requestedBy: auth.user.id, interactive: true })
  await writeAudit(pool, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'surface.proposals', outcome: task ? 'success' : 'failure', targetType: 'project', targetId: project.id,
    details: { surface_id: s.rows[0].id, task_id: task },
  })
  if (!task) throw apiError(409, 'E_SURFACE_AI_UNAVAILABLE')
  return { task_id: task }
})
