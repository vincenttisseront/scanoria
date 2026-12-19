// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/veille/watches (viewer) : suivre un composant ou un éditeur
// (1.3.2, W17). Les alertes de veille qui le touchent arrivent alors aussi par
// l'abonnement « ce qui me touche ».

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { actorOf } from '../../../notify/http'
import { WatchCreate, addWatch } from '../../../veille/watches'
import { mapWatchError } from '../../../veille/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const b = await readValidated(event, WatchCreate)
  try {
    const w = await addWatch(getPool(), auth.user.id, b, actorOf(event, auth))
    setResponseStatus(event, 201)
    return w
  }
  catch (err) {
    mapWatchError(err)
  }
})
