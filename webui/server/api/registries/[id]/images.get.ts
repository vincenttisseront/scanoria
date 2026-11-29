// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/registries/:id/images?gone=1 (admin) : images découvertes, par empreinte,
// avec leur projet et leur dernière analyse.

import { defineEventHandler, getQuery, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { getRegistry, listImages } from '../../../registries/service'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  const pool = getPool()
  if (!await getRegistry(pool, id)) throw apiError(404, 'E_NOT_FOUND')
  const q = getQuery(event)
  return { images: await listImages(pool, id, { includeGone: q.gone === '1' }) }
})
