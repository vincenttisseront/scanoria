// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/dast/targets/:id/resolve {accept_change?} (admin humain) :
// nouvelle résolution du nom par le helper. Une résolution qui a changé
// n'élargit jamais l'accès : accept_change confirme les nouvelles adresses.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { resolveDastTarget } from '../../../../dast/targets'
import { dastActor, mapDastError } from '../../../../dast/http'

const body = z.strictObject({ accept_change: z.boolean().default(false) })

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const { accept_change } = await readValidated(event, body)
  try {
    const out = await resolveDastTarget(getPool(), getRouterParam(event, 'id') ?? '', accept_change, actor)
    setResponseStatus(event, 202)
    return { target: out.target, request_id: out.requestId }
  }
  catch (err) {
    mapDastError(err)
  }
})
