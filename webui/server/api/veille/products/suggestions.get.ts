// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/products/suggestions (viewer) : produits proposés (1.3.3,
// W16) d'après la détection du projet (F1) et son inventaire d'agents (K7),
// ou pour l'appliance ; seulement ceux qui ne sont pas encore déclarés.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { queryValidated, requireRole } from '../../../utils/http'
import { ProductQuery, productSuggestions } from '../../../veille/products'
import { mapProductError } from '../../../veille/products-http'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const q = queryValidated(event, ProductQuery)
  try {
    return { items: await productSuggestions(getPool(), q.project_id ?? null) }
  }
  catch (err) {
    mapProductError(err)
  }
})
