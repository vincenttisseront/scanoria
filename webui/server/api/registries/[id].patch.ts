// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/registries/:id (admin) : adresse, jeton (null : retiré), filtres, activation.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../utils/db'
import { readValidated, requireRole } from '../../utils/http'
import { uuidParam } from '../../gates/http'
import { registryUpdateSchema, updateRegistry } from '../../registries/service'
import { registryCall } from '../../registries/http'
import { userActor } from '../../tickets/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const id = uuidParam(getRouterParam(event, 'id'))
  const body = await readValidated(event, registryUpdateSchema)
  return registryCall(() => updateRegistry(getPool(), id, body, userActor(event, auth.user)))
})
