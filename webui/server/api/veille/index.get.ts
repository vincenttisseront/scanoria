// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille (viewer) : page Veille (1.3.2, W12). Fil des avis qui
// touchent nos projets, dédupliqués par alias, avec composants, projets,
// chemin d'attaque et raisons de haut risque. Lecture seule.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { VeilleQuery, veilleFeed } from '../../veille/feed'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const q = queryValidated(event, VeilleQuery)
  return veilleFeed(getPool(), { id: auth.user.id }, q)
})
