// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/:id/attack-paths (viewer) : chemins d'attaque du résultat
// (P2) dans sa dernière analyse : route HTTP d'entrée, garde
// d'authentification vue ou non, fichiers traversés par les imports internes
// jusqu'au fichier du résultat ou à l'import de son composant. Lecture seule.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { findingAttackPaths } from '../../../critical/view'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const out = await findingAttackPaths(getPool(), id)
  if (!out) throw apiError(404, 'E_NOT_FOUND')
  return out
})
