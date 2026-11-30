// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/runs/:id/verify : vérification complète d'une sauvegarde → 202.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { requestRestore } from '../../../../backup/backups'
import { backupActor, mapBackupError } from '../../../../backup/http'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  try {
    const out = await requestRestore(getPool(), getRouterParam(event, 'id') ?? '', 'verify', false, actor)
    setResponseStatus(event, 202)
    return { run: out.run, request_id: out.requestId }
  }
  catch (err) {
    mapBackupError(err)
  }
})
