// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/dast/targets/:id (admin humain) : retire la cible ; son
// authentification est effacée et le helper retire l'enregistrement root.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { removeDastTarget } from '../../../dast/targets'
import { dastActor, mapDastError } from '../../../dast/http'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  try {
    const out = await removeDastTarget(getPool(), getRouterParam(event, 'id') ?? '', actor)
    setResponseStatus(event, 202)
    return { target: out.target, request_id: out.requestId }
  }
  catch (err) {
    mapDastError(err)
  }
})
