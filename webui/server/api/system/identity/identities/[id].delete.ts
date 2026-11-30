// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/system/identity/identities/{id} (admin) : retire un
// rattachement ; un compte externe sans plus aucune identité est désactivé.
// Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool, withTransaction } from '../../../../utils/db'
import { requireIdentityAdmin } from '../../../../auth/http'
import { adminUnlink } from '../../../../auth/admin'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  return withTransaction(getPool(), db => adminUnlink(db, actor, getRouterParam(event, 'id') ?? ''))
})
