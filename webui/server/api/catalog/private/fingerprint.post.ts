// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/catalog/private/fingerprint (admin) : aperçu sans effet de
// l'empreinte d'une clé d'entreprise collée {public_key}, que l'administrateur
// compare à celle reçue du propriétaire de la clé avant de confirmer. Rien
// n'est enregistré ni journalisé ; une clé privée est refusée.

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { readValidated } from '../../../utils/http'
import { previewKey } from '../../../catalog-private/service'
import { mapPrivateCatalogError, privateCatalogContext } from '../../../catalog-private/http'

const bodySchema = z.strictObject({ public_key: z.string().trim().min(40).max(2000) })

export default defineEventHandler(async (event) => {
  privateCatalogContext(event)
  const body = await readValidated(event, bodySchema)
  try {
    return await previewKey(body.public_key)
  }
  catch (err) {
    mapPrivateCatalogError(err)
  }
})
