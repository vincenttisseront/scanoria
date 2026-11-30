// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/catalog/modules/:id/sso (lecteur) : état de la connexion unique du
// module (1.0, contrat 56). Émetteur, identifiant client et adresse de rappel
// pour les administrateurs seulement ; jamais de secret.

import { defineEventHandler, getRouterParam } from 'h3'
import { apiError, requireAuth } from '../../../../utils/http'
import { loadCatalogContext } from '../../../../utils/catalog-view'
import { getPool } from '../../../../utils/db'
import { getConfig } from '../../../../utils/config'
import { getSsoView } from '../../../../sso/service'
import { MODULE_ID_RE, hasRole } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  const auth = requireAuth(event)
  const id = getRouterParam(event, 'id') ?? ''
  if (!MODULE_ID_RE.test(id)) throw apiError(404, 'E_NOT_FOUND')
  const ctx = await loadCatalogContext()
  const installed = ctx.installed.find(m => m.id === id)
  if (!installed) throw apiError(404, 'E_NOT_INSTALLED')
  return getSsoView(getPool(), getConfig(), id, installed, hasRole(auth.user.role, 'admin'))
})
