// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/findings/:id/vendor-vex (operator) : 1.3.4 (W6), demande
// d'exception d'après une déclaration « non affecté » d'un éditeur (avis CSAF)
// qui couvre le résultat. Corps : {vuln_id, url} d'une déclaration renvoyée par
// GET /api/findings/:id/threat (vendor_statements). Une DEMANDE seulement
// (requested_via « tool-import », statut VEX not_affected, 90 jours), approuvée
// ensuite par un administrateur ; jamais pour un avis MAL- (H4) ni contre un
// verrou (G8). → 201 avec la demande ; 404 sans déclaration ; 409 E_EXISTS
// si une demande ou une exception en cours la couvre déjà.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { z } from 'zod'
import { getPool, withTransaction } from '../../../utils/db'
import { apiError, readValidated, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { exceptionHttpError } from '../../../findings/exceptions-http'
import { requestFromVendor, VendorVexError } from '../../../veille/csaf-request'

const Body = z.strictObject({
  vuln_id: z.string().regex(/^CVE-[0-9]{4}-[0-9]{4,12}$/i),
  url: z.string().max(2048).regex(/^https:\/\/\S+$/),
})

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const body = await readValidated(event, Body)
  try {
    const row = await withTransaction(getPool(), db => requestFromVendor(db, id, body, { id: auth.user.id, username: auth.user.username }))
    setResponseStatus(event, 201)
    return row
  }
  catch (err) {
    if (err instanceof VendorVexError) throw apiError(err.code === 'E_EXISTS' ? 409 : 404, err.code)
    throw exceptionHttpError(err)
  }
})
