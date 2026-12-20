// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/veille/products/:id : retirer un produit déclaré (1.3.3, W16).
// Opérateur pour un projet, administrateur pour l'appliance ; tracé.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireAuth } from '../../../utils/http'
import { actorOf } from '../../../notify/http'
import { productScope, removeProduct } from '../../../veille/products'
import { mapProductError, requireProductRole } from '../../../veille/products-http'

export default defineEventHandler(async (event) => {
  requireAuth(event)
  const id = getRouterParam(event, 'id') ?? ''
  const scope = await productScope(getPool(), id)
  if (!scope) throw apiError(404, 'E_NOT_FOUND')
  const auth = requireProductRole(event, scope.project_id)
  try {
    await removeProduct(getPool(), id, actorOf(event, auth))
    return { ok: true }
  }
  catch (err) {
    mapProductError(err)
  }
})
