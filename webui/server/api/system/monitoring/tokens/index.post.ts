// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/system/monitoring/tokens (admin) : nouveau jeton de portée
// metrics, rendu UNE seule fois ici (seule son empreinte est gardée).

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { readValidated, requireRole } from '../../../../utils/http'
import { actorOf } from '../../../../notify/http'
import { createToken } from '../../../../metrics/tokens'
import { mapMetricsError, TokenCreate } from '../../../../metrics/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, TokenCreate)
  try {
    const r = await createToken(getPool(), { name: body.name, expiresInDays: body.expires_in_days }, actorOf(event, auth))
    setResponseStatus(event, 201)
    return { token: r.token, ...r.view }
  }
  catch (err) {
    mapMetricsError(err)
  }
})
