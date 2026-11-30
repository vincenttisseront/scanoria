// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/system/identity (admin) : fournisseurs (sans aucun secret, seulement
// sa présence et son indice), identités rattachées, URI de redirection OIDC à
// déclarer chez le fournisseur, et comptes locaux administrateurs de secours.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { countActiveLocalAdmins } from '../../../utils/users'
import { requireIdentityAdmin } from '../../../auth/http'
import { redirectUri } from '../../../auth/oidc-flow'
import { listIdentities } from '../../../auth/provision'
import { listProviders, providerView } from '../../../auth/store'

export default defineEventHandler(async (event) => {
  requireIdentityAdmin(event)
  const pool = getPool()
  const providers = await Promise.all((await listProviders(pool)).map(r => providerView(pool, r)))
  return {
    providers,
    identities: await listIdentities(pool),
    redirect_uri: await redirectUri(),
    local_admins: await countActiveLocalAdmins(pool),
  }
})
