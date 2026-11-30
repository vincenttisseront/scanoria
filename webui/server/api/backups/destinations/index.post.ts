// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/destinations : déclare une destination, demande son
// essai → 202. Sans clé confirmée, une clé est créée et rendue une fois.

import { defineEventHandler, setHeader, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { createDestination, destinationBodySchema } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const body = await readValidated(event, destinationBodySchema)
  try {
    const out = await createDestination(getPool(), body, actor)
    setResponseStatus(event, 202)
    if (out.key) setHeader(event, 'Cache-Control', 'no-store')
    return { destination: out.destination, request_id: out.requestId, ...(out.key ? { key: out.key } : {}) }
  }
  catch (err) {
    mapBackupError(err)
  }
})
