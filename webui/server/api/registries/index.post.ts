// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/registries (admin) {name, kind, base_url, username?, token?, include?, exclude?} :
// déclare un registre à surveiller (HTTPS seulement, jeton chiffré). Audit
// registries.create, sans le jeton. La découverte part au passage suivant.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { readValidated, requireRole } from '../../utils/http'
import { createRegistry, registryCreateSchema } from '../../registries/service'
import { registryCall } from '../../registries/http'
import { userActor } from '../../tickets/http'
import { wakeRegistries } from '../../registries/wake'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, registryCreateSchema)
  const row = await registryCall(() => createRegistry(getPool(), body, userActor(event, auth.user)))
  wakeRegistries()
  setResponseStatus(event, 201)
  return row
})
