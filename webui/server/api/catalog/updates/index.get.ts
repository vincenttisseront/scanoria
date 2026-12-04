// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/catalog/updates (lecteur) : mises à jour des modules installés
// (§ 4.3). Version et empreinte en service, dernière version de l'index signé,
// changements calculés, notes publiées, risque, blocages, âge des bases.

import { defineEventHandler } from 'h3'
import { requireAuth } from '../../../utils/http'
import { loadCatalogContext } from '../../../utils/catalog-view'
import { buildModuleUpdates } from '../../../utils/module-updates'

export default defineEventHandler(async (event) => {
  requireAuth(event)
  return buildModuleUpdates(await loadCatalogContext())
})
