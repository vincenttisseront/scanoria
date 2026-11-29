// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/notifications/channels (admin) : nouveau canal. Webhook : le
// secret HMAC est généré par l'appliance et rendu UNE seule fois ici. SMTP :
// les administrateurs sont abonnés aux événements par défaut (principe 8).

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { ChannelCreate } from '../../../notify/config'
import { createChannel } from '../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, ChannelCreate)
  try {
    const r = await createChannel(getPool(), body, actorOf(event, auth))
    setResponseStatus(event, 201)
    return r
  }
  catch (err) {
    mapNotifyError(err)
  }
})
