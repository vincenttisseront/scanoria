// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/catalog/private/:id (admin) : active ou désactive un catalogue
// privé, change son adresse ou sa clé (nouvelle empreinte confirmée, alerte
// aux administrateurs). Désactiver est refusé tant qu'un module installé en
// vient (409 E_PRIVCAT_IN_USE).

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, readValidated } from '../../../utils/http'
import { updatePrivateCatalog } from '../../../catalog-private/service'
import { mapPrivateCatalogError, privateCatalogContext, updateSchema } from '../../../catalog-private/http'
import { UUID_V4_RE } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  const ctx = privateCatalogContext(event)
  const id = getRouterParam(event, 'id') ?? ''
  if (!UUID_V4_RE.test(id)) throw apiError(404, 'E_NOT_FOUND')
  const body = await readValidated(event, updateSchema)
  try {
    const out = await updatePrivateCatalog(getPool(), id, body, ctx)
    setResponseStatus(event, out.request_id ? 202 : 200)
    return out
  }
  catch (err) {
    mapPrivateCatalogError(err)
  }
})
