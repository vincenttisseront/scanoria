// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/backups (admin humain) : clé (état, empreinte), destinations,
// historique, santé et planification. Jamais un secret.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { assertHumanAdmin, backupOverview } from '../../backup/backups'
import { backupActor, mapBackupError } from '../../backup/http'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  try {
    await assertHumanAdmin(getPool(), actor.userId)
    return await backupOverview(getPool())
  }
  catch (err) {
    mapBackupError(err)
  }
})
