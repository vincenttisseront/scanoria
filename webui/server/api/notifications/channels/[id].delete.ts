// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/notifications/channels/:id (admin) : canal, abonnements et
// envois en attente supprimés ; son secret aussi.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { deleteChannel } from '../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  try {
    await deleteChannel(getPool(), getRouterParam(event, 'id') ?? '', actorOf(event, auth))
    return { ok: true }
  }
  catch (err) {
    mapNotifyError(err)
  }
})
