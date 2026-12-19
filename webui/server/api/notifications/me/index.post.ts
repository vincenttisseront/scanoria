// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/notifications/me : l'utilisateur s'abonne lui-même (courriel de
// son compte, canal SMTP de l'appliance), pour un projet ou tous, aux seuls
// événements que son rôle lui permet de voir.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, readValidated, requireAuth } from '../../../utils/http'
import { MySubscriptionCreate } from '../../../notify/config'
import { addSubscriptions, personalChannel } from '../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireAuth(event)
  const b = await readValidated(event, MySubscriptionCreate)
  const pool = getPool()
  const ch = await personalChannel(pool)
  if (!ch || (b.channel_id && b.channel_id !== ch.id)) throw apiError(409, 'E_PRECONDITION', { reason: 'E_NO_SMTP_CHANNEL' })
  try {
    return { created: await addSubscriptions(pool, { channelId: ch.id, events: b.events, projectId: b.project_id, userId: auth.user.id, scope: b.scope }, actorOf(event, auth)) }
  }
  catch (err) {
    mapNotifyError(err)
  }
})
