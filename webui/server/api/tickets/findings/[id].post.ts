// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/tickets/findings/:id (operator) {ticket_id?} : crée maintenant le
// ticket d'un résultat confirmé (sans seuil de gravité, sans attendre l'IA),
// ou le rattache à un ticket ouvert du même projet. Jamais deux tickets pour
// un résultat ; l'appliance ne ferme jamais un ticket.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, readValidated, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../gates/http'
import { ensureTicket } from '../../../tickets/ensure'
import { findingTicketSchema } from '../../../tickets/schemas'
import { findingTicketView, userActor } from '../../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = uuidParam(getRouterParam(event, 'id'))
  const body = await readValidated(event, findingTicketSchema)
  const pool = getPool()
  const out = await ensureTicket(pool, id, { manual: true, attachTo: body.ticket_id ?? null, actor: userActor(event, auth.user) })
  if (out.status === 'skipped') {
    if (out.reason === 'not-found') throw apiError(404, 'E_NOT_FOUND')
    throw apiError(409, 'E_PRECONDITION', { reason: out.reason })
  }
  if (out.status === 'error') throw apiError(502, 'E_UNAVAILABLE', { reason: out.code })
  return { outcome: out.status, ...(await findingTicketView(pool, id)) }
})
