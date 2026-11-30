// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/backups/destinations/:id : retire la destination et son
// historique (les archives restent sur la destination) → 202.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { deleteDestination } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  try {
    const out = await deleteDestination(getPool(), getRouterParam(event, 'id') ?? '', actor)
    setResponseStatus(event, 202)
    return { request_id: out.requestId }
  }
  catch (err) {
    mapBackupError(err)
  }
})
