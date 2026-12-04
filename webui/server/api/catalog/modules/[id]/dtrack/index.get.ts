// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/catalog/modules/dependency-track/dtrack (lecteur, 1.1) : pilotage
// de Dependency-Track tel que le helper l'a publié (version, santé, mesures du
// portefeuille, projets de Scanoria et leurs versions, politiques, dernier
// nettoyage). Aucune valeur secrète ; la console ne joint jamais le service.

import { defineEventHandler, getRouterParam } from 'h3'
import { apiError, requireAuth } from '../../../../../utils/http'
import { getPool } from '../../../../../utils/db'
import { getConfig } from '../../../../../utils/config'
import { DTRACK_MODULE, getDtrackView } from '../../../../../dtrack'

export default defineEventHandler(async (event) => {
  requireAuth(event)
  if (getRouterParam(event, 'id') !== DTRACK_MODULE) throw apiError(404, 'E_NOT_FOUND')
  const view = await getDtrackView(getPool(), getConfig())
  if (!view.installed) throw apiError(404, 'E_NOT_INSTALLED')
  return view
})
