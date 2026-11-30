// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/runs/:id/restore {confirm: true} : restauration après la
// modale de confirmation ; le helper vérifie d'abord et revient en arrière si
// la santé échoue → 202.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { requestRestore } from '../../../../backup/backups'
import { backupActor, mapBackupError } from '../../../../backup/http'
import { restoreBodySchema } from '../../../../backup/schemas'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const { confirm } = await readValidated(event, restoreBodySchema)
  try {
    const out = await requestRestore(getPool(), getRouterParam(event, 'id') ?? '', 'restore', confirm, actor)
    setResponseStatus(event, 202)
    return { run: out.run, request_id: out.requestId }
  }
  catch (err) {
    mapBackupError(err)
  }
})
