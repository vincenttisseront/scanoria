// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/system/monitoring (admin) : accès à /metrics sans jeton depuis
// un réseau d'administration déclaré (activé par défaut), tracé dans l'audit.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { actorOf } from '../../../notify/http'
import { setMetricsSettings } from '../../../metrics/tokens'
import { MonitoringPatch } from '../../../metrics/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, MonitoringPatch)
  await setMetricsSettings(getPool(), body, actorOf(event, auth))
  return { settings: body }
})
