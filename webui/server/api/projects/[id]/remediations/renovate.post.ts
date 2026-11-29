// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/projects/:id/remediations/renovate (operator) : lance Renovate
// maintenant (H8), sans attendre la passe quotidienne. 409 si le module est
// absent, la forge inutilisable, rien n'est vulnérable ou une exécution est
// déjà en cours. Aucune PR n'est jamais fusionnée.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { getConfig } from '../../../../utils/config'
import { writeAudit } from '../../../../utils/audit'
import { readModulesState } from '../../../../utils/catalog'
import { apiError, clientAddress, requireRole } from '../../../../utils/http'
import { requireProject } from '../../../../projects/guards'
import { readPlanCatalog } from '../../../../scans/plan'
import { enqueueRemediation } from '../../../../remediation/renovate'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  const cfg = getConfig()
  const state = await readModulesState(cfg.modulesStateFile)
  if (!state.available) throw apiError(503, 'E_STATE_UNAVAILABLE')
  const scanId = await enqueueRemediation(pool, { projectId: project.id, installed: state.modules, catalog: await readPlanCatalog(cfg.catalogIndexFile) })
  await writeAudit(pool, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'remediation.renovate', outcome: scanId ? 'success' : 'failure', targetType: 'project', targetId: project.id,
    details: { slug: project.slug, scan_id: scanId },
  })
  if (!scanId) throw apiError(409, 'E_REMEDIATION_UNAVAILABLE')
  return { scan_id: scanId }
})
