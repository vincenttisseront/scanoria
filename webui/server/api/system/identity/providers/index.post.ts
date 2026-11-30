// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/system/identity/providers (admin) {kind, name, config, group_roles, secret?} :
// déclare un fournisseur, désactivé tant qu'un essai n'a pas réussi. Le secret
// est chiffré (ldap-bind, idp-secret) et n'est jamais rendu. Audité.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { requireIdentityAdmin } from '../../../../auth/http'
import { adminCreateProvider } from '../../../../auth/admin'
import { providerCreateSchema } from '../../../../auth/config'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  const body = await readValidated(event, providerCreateSchema)
  const view = await adminCreateProvider(getPool(), actor, body)
  setResponseStatus(event, 201)
  return view
})
