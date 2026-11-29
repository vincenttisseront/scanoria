// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/system/defectdojo/exports/:scanId/retry (admin) : relance d'un
// export abandonné après 20 essais ; 409 E_PRECONDITION s'il n'est pas « failed ».

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../../utils/db'
import { apiError, requireRole } from '../../../../../utils/http'
import { uuidParam } from '../../../../../gates/http'
import { userActor } from '../../../../../tickets/http'
import { retryExport } from '../../../../../dojo/export'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const scanId = uuidParam(getRouterParam(event, 'scanId'))
  if (!await retryExport(getPool(), scanId, userActor(event, auth.user))) throw apiError(409, 'E_PRECONDITION')
  return { ok: true }
})
