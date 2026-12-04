// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/:id/paths (viewer) : chemins d'introduction du composant
// d'un résultat de dépendance, de l'application jusqu'à lui, lus dans le
// graphe du SBOM de la dernière analyse (sbom_edges). Lecture seule.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { findingPaths } from '../../../sbom/paths'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const out = await findingPaths(getPool(), id)
  if (!out) throw apiError(404, 'E_NOT_FOUND')
  return out
})
