// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/backups/settings {external} (admin humain) : l'appliance est
// sauvegardée en dehors d'elle-même (VM sauvegardée par l'hyperviseur ou un
// outil dédié). Sans destination, l'alerte « non sauvegardée » laisse alors
// place à une mention neutre. Tracé dans l'audit.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { readValidated } from '../../utils/http'
import { setBackupSettings } from '../../backup/backups'
import { backupActor, mapBackupError } from '../../backup/http'
import { settingsBodySchema } from '../../backup/schemas'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const body = await readValidated(event, settingsBodySchema)
  try {
    return { settings: await setBackupSettings(getPool(), body, actor) }
  }
  catch (err) {
    mapBackupError(err)
  }
})
