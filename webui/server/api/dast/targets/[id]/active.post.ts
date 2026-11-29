// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/dast/targets/:id/active {confirm: true, url} (admin humain) :
// passe la cible en mode actif après la modale de confirmation (ce qui sera
// envoyé, les risques) ; l'URL confirmée doit être celle de la cible.
// Confirmation tracée dans l'audit avec les adresses épinglées.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { activeConfirmSchema, confirmActiveMode } from '../../../../dast/targets'
import { dastActor, mapDastError } from '../../../../dast/http'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const body = await readValidated(event, activeConfirmSchema)
  try {
    const out = await confirmActiveMode(getPool(), getRouterParam(event, 'id') ?? '', body, actor)
    setResponseStatus(event, 202)
    return { target: out.target, request_id: out.requestId }
  }
  catch (err) {
    mapDastError(err)
  }
})
