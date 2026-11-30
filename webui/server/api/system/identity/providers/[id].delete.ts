// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/system/identity/providers/{id} (admin) : retire le fournisseur,
// ses identités rattachées et son secret ; les comptes externes qui n'ont plus
// aucune identité sont désactivés et leurs sessions révoquées. Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool, withTransaction } from '../../../../utils/db'
import { requireIdentityAdmin } from '../../../../auth/http'
import { adminDeleteProvider, requireProvider } from '../../../../auth/admin'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  return withTransaction(getPool(), async (db) => {
    const row = await requireProvider(db, getRouterParam(event, 'id'))
    return { ok: true, ...(await adminDeleteProvider(db, actor, row)) }
  })
})
