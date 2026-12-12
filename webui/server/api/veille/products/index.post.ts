// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/veille/products : déclarer un produit utilisé hors SBOM (1.3.3,
// W16). Opérateur pour un projet, administrateur pour l'appliance ; tracé.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireAuth } from '../../../utils/http'
import { actorOf } from '../../../notify/http'
import { ProductCreate, addProduct } from '../../../veille/products'
import { mapProductError, requireProductRole } from '../../../veille/products-http'

export default defineEventHandler(async (event) => {
  requireAuth(event)
  const b = await readValidated(event, ProductCreate)
  const auth = requireProductRole(event, b.project_id)
  try {
    const p = await addProduct(getPool(), b, actorOf(event, auth))
    setResponseStatus(event, 201)
    return p
  }
  catch (err) {
    mapProductError(err)
  }
})
