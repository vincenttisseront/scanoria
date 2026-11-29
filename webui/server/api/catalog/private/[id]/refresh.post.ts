// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/catalog/private/:id/refresh (admin) : relit l'index privé à son
// adresse HTTPS et le fait vérifier puis publier par le helper (202).

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError } from '../../../../utils/http'
import { refreshPrivateCatalog } from '../../../../catalog-private/service'
import { mapPrivateCatalogError, privateCatalogContext } from '../../../../catalog-private/http'
import { UUID_V4_RE } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  const ctx = privateCatalogContext(event)
  const id = getRouterParam(event, 'id') ?? ''
  if (!UUID_V4_RE.test(id)) throw apiError(404, 'E_NOT_FOUND')
  try {
    const out = await refreshPrivateCatalog(getPool(), id, ctx)
    setResponseStatus(event, 202)
    return out
  }
  catch (err) {
    mapPrivateCatalogError(err)
  }
})
