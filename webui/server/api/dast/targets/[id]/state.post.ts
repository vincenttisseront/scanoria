// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/dast/targets/:id/state {state: active|suspended} (admin humain) :
// suspend (plus rien n'est scanné) ou reprend une cible non expirée.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { setDastTargetState } from '../../../../dast/targets'
import { dastActor, mapDastError } from '../../../../dast/http'

const body = z.strictObject({ state: z.enum(['active', 'suspended']) })

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const { state } = await readValidated(event, body)
  try {
    const out = await setDastTargetState(getPool(), getRouterParam(event, 'id') ?? '', state, actor)
    setResponseStatus(event, 202)
    return { target: out.target, request_id: out.requestId }
  }
  catch (err) {
    mapDastError(err)
  }
})
