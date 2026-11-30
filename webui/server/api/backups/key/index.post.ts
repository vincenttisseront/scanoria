// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/backups/key : crée la clé (rendue une seule fois, en attente de
// confirmation) ou reprend une clé existante (confirmée d'emblée).

import { defineEventHandler, setHeader } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { generateBackupKey, importBackupKey } from '../../../backup/backups'
import { backupActor, mapBackupError } from '../../../backup/http'
import { keyCreateSchema } from '../../../backup/schemas'

export default defineEventHandler(async (event) => {
  const actor = backupActor(event)
  const body = await readValidated(event, keyCreateSchema)
  try {
    if (body.mode === 'import') return { key: await importBackupKey(getPool(), body.value, actor) }
    // La valeur ne doit rester dans aucun cache.
    setHeader(event, 'Cache-Control', 'no-store')
    const out = await generateBackupKey(getPool(), actor)
    return { key: { state: 'pending', fingerprint: out.fingerprint }, value: out.value }
  }
  catch (err) {
    mapBackupError(err)
  }
})
