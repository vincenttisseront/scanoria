// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/runners/:id/jobs (admin) : jobs récents de la portée d'un runner
// (dépôt seulement), lus dans la forge. Forge injoignable : liste vide et
// erreur signalée, jamais de détail de jeton.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { getConfig } from '../../../utils/config'
import { apiError, requireRole } from '../../../utils/http'
import { forgeAccess, getForge } from '../../../forges/index'
import { ForgeError } from '../../../forges/http'
import { recentJobs } from '../../../forges/runners'
import { getRegistration } from '../../../runners/registrations'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const pool = getPool()
  const reg = await getRegistration(pool, getConfig(), getRouterParam(event, 'id') ?? '')
  if (!reg) throw apiError(404, 'E_NOT_FOUND')
  const forge = await getForge(pool, reg.forge_id)
  if (!forge) throw apiError(404, 'E_NOT_FOUND')
  try {
    return { jobs: await recentJobs(await forgeAccess(pool, forge), reg.scope), error: null }
  }
  catch (err) {
    return { jobs: [], error: err instanceof ForgeError ? err.code : 'E_FORGE_NETWORK' }
  }
})
