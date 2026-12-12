// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/dast/targets/:id/recette {url, not_production: true, confirm: true,
// ttl_minutes?} (admin humain, 1.1.41) : une cible éphémère déclarée à la
// main devient une recette, sans la chaîne de déploiement (J14). L'URL est
// retapée, l'absence de production attestée ; durée de vie de 24 h au plus,
// mode actif confirmé par l'administrateur. Une cible permanente est refusée.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { manualRecetteSchema, declareManualRecette } from '../../../../dast/targets'
import { dastActor, mapDastError } from '../../../../dast/http'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const body = await readValidated(event, manualRecetteSchema)
  try {
    const out = await declareManualRecette(getPool(), getRouterParam(event, 'id') ?? '', body, actor)
    setResponseStatus(event, 202)
    return { target: out.target, request_id: out.requestId }
  }
  catch (err) {
    mapDastError(err)
  }
})
