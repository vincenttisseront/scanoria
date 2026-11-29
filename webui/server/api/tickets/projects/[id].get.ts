// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/tickets/projects/:id (viewer) : gestionnaire effectif du projet
// (sa forge par défaut), cible, gravité minimale et état (droit manquant…).

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { projectTicketView } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return projectTicketView(getPool(), uuidParam(getRouterParam(event, 'id')))
})
