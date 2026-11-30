// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/key/confirm {suffix} : la personne retape les derniers
// caractères de la clé en attente, qui devient celle du helper.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { confirmBackupKey } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'
import { keyConfirmSchema } from '../../../backup/schemas'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const { suffix } = await readValidated(event, keyConfirmSchema)
  try {
    return { key: await confirmBackupKey(getPool(), suffix, actor) }
  }
  catch (err) {
    mapBackupError(err)
  }
})
