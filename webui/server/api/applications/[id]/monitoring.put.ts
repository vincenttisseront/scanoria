// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/applications/:id/monitoring {enabled, hour_from, hour_to} (operator
// humain) : surveillance hebdomadaire en lecture seule (1.6.1, T2).

import { defineEventHandler, getRouterParam } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { dastActor, mapDastError } from '../../../dast/http'
import { setMonitoring } from '../../../online/monitor'

const hour = z.int().min(0).max(23)
const body = z.strictObject({ enabled: z.boolean(), hour_from: hour, hour_to: hour })

export default defineEventHandler(async (event) => {
  const actor = dastActor(event, 'operator')
  const input = await readValidated(event, body)
  try {
    return { monitoring: await setMonitoring(getPool(), getRouterParam(event, 'id') ?? '', input, actor) }
  }
  catch (err) {
    mapDastError(err)
  }
})
