// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/catalog/private/:id (admin) : retire un catalogue privé, après
// une modale explicite. Refusé tant qu'un module installé en vient (409
// E_PRIVCAT_IN_USE, avec la liste). Sinon : désactivé, publication retirée
// par le helper, puis ligne supprimée quand le helper confirme (202).

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError } from '../../../utils/http'
import { removePrivateCatalog } from '../../../catalog-private/service'
import { mapPrivateCatalogError, privateCatalogContext } from '../../../catalog-private/http'
import { UUID_V4_RE } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  const ctx = privateCatalogContext(event)
  const id = getRouterParam(event, 'id') ?? ''
  if (!UUID_V4_RE.test(id)) throw apiError(404, 'E_NOT_FOUND')
  try {
    const out = await removePrivateCatalog(getPool(), id, ctx)
    setResponseStatus(event, 202)
    return out
  }
  catch (err) {
    mapPrivateCatalogError(err)
  }
})
