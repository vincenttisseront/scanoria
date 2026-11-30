// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/runs {destination_id?} : sauvegarde à la demande → 202.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { startBackup } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'
import { runBodySchema } from '../../../backup/schemas'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const body = await readValidated(event, runBodySchema)
  try {
    const out = await startBackup(getPool(), body.destination_id ?? null, actor)
    setResponseStatus(event, 202)
    return out
  }
  catch (err) {
    mapBackupError(err)
  }
})
