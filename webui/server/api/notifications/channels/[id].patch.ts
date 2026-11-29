// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/notifications/channels/:id (admin) : nom, activation,
// configuration, mot de passe SMTP, rotation du secret HMAC (rendu une fois).

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { ChannelPatch } from '../../../notify/config'
import { updateChannel } from '../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, ChannelPatch)
  try {
    return await updateChannel(getPool(), getRouterParam(event, 'id') ?? '', body, actorOf(event, auth))
  }
  catch (err) {
    mapNotifyError(err)
  }
})
