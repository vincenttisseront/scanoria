// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/notifications/subscriptions/:id : un administrateur retire
// n'importe quel abonnement ; tout autre utilisateur, seulement les siens.

import { defineEventHandler, getRouterParam } from 'h3'
import { hasRole } from '#shared/schemas'
import { getPool } from '../../../utils/db'
import { requireAuth } from '../../../utils/http'
import { removeSubscription } from '../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireAuth(event)
  try {
    await removeSubscription(getPool(), getRouterParam(event, 'id') ?? '', actorOf(event, auth), hasRole(auth.user.role, 'admin') ? null : auth.user.id)
    return { ok: true }
  }
  catch (err) {
    mapNotifyError(err)
  }
})
