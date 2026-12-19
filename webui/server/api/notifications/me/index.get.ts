// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/notifications/me : abonnements personnels de l'utilisateur, canal
// SMTP utilisé, adresse et événements que son rôle lui permet de recevoir.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireAuth } from '../../../utils/http'
import { listSubscriptions, personalChannel } from '../../../notify/channels'
import { NOTIFY_EVENTS, roleAllows } from '../../../notify/render'

export default defineEventHandler(async (event) => {
  const auth = requireAuth(event)
  const pool = getPool()
  const me = (await pool.query<{ email: string | null }>(`SELECT email FROM users WHERE id = $1`, [auth.user.id])).rows[0]
  return {
    channel: await personalChannel(pool),
    email: me?.email ?? null,
    events: NOTIFY_EVENTS.filter(e => roleAllows(auth.user.role, e)),
    subscriptions: await listSubscriptions(pool, { userId: auth.user.id }),
  }
})
