// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/backups/destinations/:id : modifie une destination ; une adresse
// ou un accès changé est essayé de nouveau.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { destinationUpdateSchema, updateDestination } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const body = await readValidated(event, destinationUpdateSchema)
  try {
    const out = await updateDestination(getPool(), getRouterParam(event, 'id') ?? '', body, actor)
    return { destination: out.destination, request_id: out.requestId }
  }
  catch (err) {
    mapBackupError(err)
  }
})
