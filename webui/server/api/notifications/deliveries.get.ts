// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/notifications/deliveries (admin) : derniers envois, leur état et
// leurs essais ; jamais le contenu (effacé après l'envoi, seule l'empreinte reste).

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { DeliveriesQuery } from '../../notify/config'
import { listDeliveries } from '../../notify/channels'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  return { deliveries: await listDeliveries(getPool(), queryValidated(event, DeliveriesQuery)) }
})
