// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/destinations/:id/test : nouvel essai de la destination → 202.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { testDestination } from '../../../../backup/backups'
import { backupActor, mapBackupError } from '../../../../backup/http'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  try {
    const out = await testDestination(getPool(), getRouterParam(event, 'id') ?? '', actor)
    setResponseStatus(event, 202)
    return { destination: out.destination, request_id: out.requestId }
  }
  catch (err) {
    mapBackupError(err)
  }
})
