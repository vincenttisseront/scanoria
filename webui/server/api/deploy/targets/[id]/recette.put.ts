// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/deploy/targets/:id/recette (administrateur humain, session
// seulement) : déclare ou remplace la politique de recette (J14, contrat 54)
// d'une cible cd-trigger de release : modèle d'URL des environnements de
// recette, propriétaire, attestation d'autorisation, durée de vie des cibles.
// Un jeton d'API, un jeton OIDC ou un compte « agent » / « bot » est refusé.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { apiError, clientAddress, readValidated, requireRole } from '../../../../utils/http'
import { getTarget } from '../../../../deploy/targets'
import { declareRecettePolicy, recetteDeclareSchema } from '../../../../deploy/recette'

export default defineEventHandler(async (event) => {
  if (event.context.apiToken) throw apiError(403, 'E_NOT_HUMAN')
  const auth = requireRole(event, 'admin')
  const pool = getPool()
  const target = await getTarget(pool, getRouterParam(event, 'id') ?? '')
  if (!target) throw apiError(404, 'E_NOT_FOUND')
  const body = await readValidated(event, recetteDeclareSchema)
  const actor = { type: 'user' as const, userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) }
  return { recette: await declareRecettePolicy(pool, target, body, actor) }
})
