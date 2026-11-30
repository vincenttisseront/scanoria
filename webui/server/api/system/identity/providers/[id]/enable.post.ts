// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/system/identity/providers/{id}/enable (admin) {enabled} :
// activation seulement après un essai réussi de l'administrateur qui active
// (409 E_IDP_NOT_TESTED), au plus un OIDC actif (409 E_IDP_OIDC_ACTIVE).
// La désactivation est toujours possible. Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool, withTransaction } from '../../../../../utils/db'
import { readValidated } from '../../../../../utils/http'
import { requireIdentityAdmin } from '../../../../../auth/http'
import { adminSetEnabled, requireProvider } from '../../../../../auth/admin'
import { enableSchema } from '../../../../../auth/config'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  const body = await readValidated(event, enableSchema)
  return withTransaction(getPool(), async (db) => {
    const row = await requireProvider(db, getRouterParam(event, 'id'))
    return adminSetEnabled(db, actor, row, body.enabled)
  })
})
