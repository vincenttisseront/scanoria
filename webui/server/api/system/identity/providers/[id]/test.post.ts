// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/system/identity/providers/{id}/test (admin) :
// - LDAP {username, password} : connexion réelle de l'administrateur à
//   l'annuaire (le mot de passe n'est ni stocké ni journalisé) ; rend le rôle
//   obtenu et les groupes ;
// - OIDC {} : découverte et clés vérifiées, puis {redirect} : l'administrateur
//   se connecte chez le fournisseur, et le retour enregistre le résultat.
// Un essai réussi (rôle obtenu) permet l'activation. Audité.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../../utils/db'
import { readValidated } from '../../../../../utils/http'
import { requireIdentityAdmin } from '../../../../../auth/http'
import { adminTestProvider, requireProvider } from '../../../../../auth/admin'
import { providerTestSchema } from '../../../../../auth/config'

export default defineEventHandler(async (event) => {
  const actor = requireIdentityAdmin(event)
  const body = await readValidated(event, providerTestSchema)
  const pool = getPool()
  const row = await requireProvider(pool, getRouterParam(event, 'id'))
  return adminTestProvider(pool, event, actor, row, body)
})
