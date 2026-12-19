// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/coverage (viewer) : couverture de veille (1.3.2, W20).
// Pour chaque type de composant des derniers SBOM, les sources qui le
// couvrent ; les composants qu'aucune source ne couvre, jamais comptés sains.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { loadCatalogContext } from '../../utils/catalog-view'
import { veilleCoverage } from '../../veille/coverage'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const ctx = await loadCatalogContext()
  return veilleCoverage(getPool(), ctx)
})
