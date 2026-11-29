// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/registries/:id (admin) : retire le registre, ses images découvertes,
// son projet technique et son jeton (confirmation par une modale de la console).

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { getConfig } from '../../utils/config'
import { uuidParam } from '../../gates/http'
import { deleteRegistry } from '../../registries/service'
import { registryCall } from '../../registries/http'
import { userActor } from '../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  await registryCall(() => deleteRegistry(getPool(), id, userActor(event, auth.user), getConfig().imagesDir))
  setResponseStatus(event, 204)
  return null
})
