// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/veille/watches/:id (viewer) : ne plus suivre une cible ; chacun
// ne retire que les siennes (1.3.2, W17).

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { actorOf } from '../../../notify/http'
import { removeWatch } from '../../../veille/watches'
import { mapWatchError } from '../../../veille/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  try {
    await removeWatch(getPool(), auth.user.id, getRouterParam(event, 'id') ?? '', actorOf(event, auth))
    return { ok: true }
  }
  catch (err) {
    mapWatchError(err)
  }
})
