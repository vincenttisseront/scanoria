// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/products (viewer) : produits déclarés hors SBOM (1.3.3,
// W16) d'un projet (?project_id=) ou de l'appliance, avec les CVE du NVD qui
// couvrent leur version et les publications du CERT-FR qui les nomment.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { queryValidated, requireRole } from '../../../utils/http'
import { ProductQuery, listProducts } from '../../../veille/products'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const q = queryValidated(event, ProductQuery)
  return { items: await listProducts(getPool(), q.project_id ?? null) }
})
