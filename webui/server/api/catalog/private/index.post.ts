// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/catalog/private (admin) : déclare un catalogue privé {name,
// public_key, fingerprint, index_url?}. L'empreinte confirmée dans la modale
// doit être celle de la clé collée ; la clé officielle est refusée. Avec une
// adresse, la première vérification part aussitôt au helper (202).

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { addPrivateCatalog } from '../../../catalog-private/service'
import { addSchema, mapPrivateCatalogError, privateCatalogContext } from '../../../catalog-private/http'

export default defineEventHandler(async (event) => {
  const ctx = privateCatalogContext(event)
  const body = await readValidated(event, addSchema)
  try {
    const out = await addPrivateCatalog(getPool(), body, ctx)
    setResponseStatus(event, out.request_id ? 202 : 201)
    return out
  }
  catch (err) {
    mapPrivateCatalogError(err)
  }
})
