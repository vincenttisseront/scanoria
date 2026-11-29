// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/catalog/private (admin) : catalogues privés (F15) — clé publique et
// empreinte, adresse de l'index, version publiée, modules, modules installés
// qui en viennent, dernière erreur, demande en cours. Jamais de clé privée :
// la console n'en reçoit ni n'en garde aucune.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { listPrivateCatalogs } from '../../../catalog-private/service'
import { privateCatalogContext } from '../../../catalog-private/http'

export default defineEventHandler(async (event) => {
  const ctx = privateCatalogContext(event)
  return listPrivateCatalogs(getPool(), ctx.cfg)
})
