// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/registries/:id/discover (admin) : découverte immédiate (la console
// affiche un indicateur d'attente). Les analyses sont mises en file comme au
// passage planifié ; erreur du registre : 502 E_REGISTRY avec son code seul.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { getConfig } from '../../../utils/config'
import { writeAudit } from '../../../utils/audit'
import { uuidParam } from '../../../gates/http'
import { discoverRegistry } from '../../../registries/discover'
import { registryCall } from '../../../registries/http'
import { userActor } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  const pool = getPool()
  const outcome = await registryCall(() => discoverRegistry(pool, id, { imagesDir: getConfig().imagesDir }))
  await writeAudit(pool, { actor: userActor(event, auth.user), action: 'registries.discover', outcome: 'success', targetType: 'registry', targetId: id, details: { ...outcome } })
  return outcome
})
