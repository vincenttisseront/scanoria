// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/key/confirm {value} : la personne recolle la clé en attente
// entière (depuis l'endroit où elle l'a rangée), qui devient celle du helper.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { confirmBackupKey } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'
import { keyConfirmSchema } from '../../../backup/schemas'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const { value } = await readValidated(event, keyConfirmSchema)
  try {
    return { key: await confirmBackupKey(getPool(), value, actor) }
  }
  catch (err) {
    mapBackupError(err)
  }
})
