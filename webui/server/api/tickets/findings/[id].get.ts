// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/tickets/findings/:id (viewer) : ticket du résultat (état, dernière
// synchronisation, analyse de vérification), ou pourquoi il n'y en a pas.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { findingTicketView } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return findingTicketView(getPool(), uuidParam(getRouterParam(event, 'id')))
})
