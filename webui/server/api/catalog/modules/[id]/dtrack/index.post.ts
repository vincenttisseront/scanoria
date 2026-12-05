// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/catalog/modules/dependency-track/dtrack (admin, 1.1) :
// {action: sync | cleanup} dépose manage-dtrack ; 202 {request_id}. Le
// nettoyage supprime dans Dependency-Track les projets dont le projet Scanoria
// n'existe plus et les versions au-delà des plus récentes : la console le fait
// confirmer dans une modale avant l'appel.

import { defineEventHandler, setResponseStatus } from 'h3'
import { apiError, clientAddress, readValidated } from '../../../../../utils/http'
import { installedModuleParam } from '../../../../../utils/catalog-actions'
import { getPool } from '../../../../../utils/db'
import { getConfig } from '../../../../../utils/config'
import { DTRACK_MODULE, DtrackError, dtrackActionSchema, requestDtrack } from '../../../../../dtrack'

export default defineEventHandler(async (event) => {
  const { id, installed } = await installedModuleParam(event)
  if (id !== DTRACK_MODULE) throw apiError(404, 'E_NOT_FOUND')
  const body = await readValidated(event, dtrackActionSchema)
  const auth = event.context.auth!
  const ip = clientAddress(event)
  try {
    const r = await requestDtrack(getPool(), getConfig(), installed, body.action, {
      actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip },
      requester: { userId: auth.user.id, username: auth.user.username, address: ip },
    })
    setResponseStatus(event, 202)
    return { request_id: r.requestId, type: 'manage-dtrack', status: 'pending' }
  }
  catch (err) {
    if (err instanceof DtrackError) throw apiError(err.status, err.code)
    throw err
  }
})
