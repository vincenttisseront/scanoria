// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/system/identity/providers/{id} (admin) {config?, group_roles?, secret?} :
// une nouvelle configuration ou un nouveau secret désactive le fournisseur
// jusqu'au prochain essai réussi ; la correspondance des groupes se change
// sans nouvel essai. Audité, sans secret.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool, withTransaction } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { requireIdentityAdmin } from '../../../../auth/http'
import { adminUpdateProvider, requireProvider } from '../../../../auth/admin'
import { providerUpdateSchema } from '../../../../auth/config'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  const body = await readValidated(event, providerUpdateSchema)
  return withTransaction(getPool(), async (db) => {
    const row = await requireProvider(db, getRouterParam(event, 'id'))
    return adminUpdateProvider(db, actor, row, body)
  })
})
