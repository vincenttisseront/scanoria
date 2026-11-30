// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/catalog/modules/:id/sso (admin) : active, désactive ou écarte la
// proposition de connexion unique {enabled, client_id?, declined?}, puis dépose
// configure-service-sso {module_id} (contrat 56) ; 202 {request_id}, ou 200
// {request_id: null} pour un simple « plus tard ».

import { defineEventHandler, setResponseStatus } from 'h3'
import { apiError, clientAddress, readValidated } from '../../../../utils/http'
import { installedModuleParam } from '../../../../utils/catalog-actions'
import { getPool } from '../../../../utils/db'
import { getConfig } from '../../../../utils/config'
import { changeSso, SsoError } from '../../../../sso/service'
import { ssoChangeSchema } from '../../../../sso/index'

export default defineEventHandler(async (event) => {
  const { id, installed } = await installedModuleParam(event)
  const body = await readValidated(event, ssoChangeSchema)
  const auth = event.context.auth!
  const ip = clientAddress(event)
  try {
    const r = await changeSso(getPool(), getConfig(), id, installed, body, {
      actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip },
      requester: { userId: auth.user.id, username: auth.user.username, address: ip },
    })
    setResponseStatus(event, r.requestId ? 202 : 200)
    return { request_id: r.requestId, type: 'configure-service-sso', status: r.requestId ? 'pending' : 'saved' }
  }
  catch (err) {
    if (err instanceof SsoError) throw apiError(err.status, err.code)
    throw err
  }
})
