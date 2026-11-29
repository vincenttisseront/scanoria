// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/dast/targets (admin humain) : déclare une cible autorisée
// (propriétaire et attestation obligatoires), toujours en mode passif. Le
// helper résout et épingle les adresses (resolve-dast-target) → 202.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { bodyToInput, createDastTarget, targetBodySchema } from '../../../dast/targets'
import { dastActor, mapDastError } from '../../../dast/http'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const body = await readValidated(event, targetBodySchema)
  try {
    const out = await createDastTarget(getPool(), bodyToInput(body, actor.userId), actor)
    setResponseStatus(event, 202)
    return { target: out.target, request_id: out.requestId }
  }
  catch (err) {
    mapDastError(err)
  }
})
