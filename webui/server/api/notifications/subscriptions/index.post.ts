// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/notifications/subscriptions (admin) : abonne un canal (ou un
// utilisateur sur un canal SMTP) à des événements, pour un projet ou tous.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { SubscriptionCreate } from '../../../notify/config'
import { addSubscriptions } from '../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const b = await readValidated(event, SubscriptionCreate)
  try {
    return { created: await addSubscriptions(getPool(), { channelId: b.channel_id, events: b.events, projectId: b.project_id, userId: b.user_id, scope: b.scope }, actorOf(event, auth)) }
  }
  catch (err) {
    mapNotifyError(err)
  }
})
