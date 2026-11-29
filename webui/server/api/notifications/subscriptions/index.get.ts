// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/notifications/subscriptions (admin) : tous les abonnements.

import { defineEventHandler, getQuery } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { listSubscriptions } from '../../../notify/channels'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const q = getQuery(event)
  const channelId = typeof q.channel_id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(q.channel_id) ? q.channel_id : undefined
  return { subscriptions: await listSubscriptions(getPool(), { channelId }) }
})
