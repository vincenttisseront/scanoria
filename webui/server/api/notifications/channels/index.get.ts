// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/notifications/channels (admin) : canaux SMTP et webhook (F10),
// état des envois ; jamais le mot de passe ni le secret HMAC.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { listChannels, personalChannel } from '../../../notify/channels'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const pool = getPool()
  return { channels: await listChannels(pool), personal_channel: await personalChannel(pool) }
})
