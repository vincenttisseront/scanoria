// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/system/identity/identities (admin) {user_id, provider_id, subject | username} :
// rattachement EXPLICITE d'une identité externe à un compte existant (jamais
// automatique). LDAP : le sujet peut être cherché par identifiant. Un compte
// local rattaché devient externe (mot de passe effacé, sessions révoquées) ;
// refusé pour le dernier administrateur local actif (409 E_LAST_ADMIN). Audité.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool, withTransaction } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { requireIdentityAdmin } from '../../../../auth/http'
import { adminLink, requireProvider } from '../../../../auth/admin'
import { linkSchema } from '../../../../auth/config'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  const body = await readValidated(event, linkSchema)
  const res = await withTransaction(getPool(), async (db) => {
    const provider = await requireProvider(db, body.provider_id)
    return adminLink(db, actor, { userId: body.user_id, provider, subject: body.subject, username: body.username })
  })
  setResponseStatus(event, 201)
  return res
})
