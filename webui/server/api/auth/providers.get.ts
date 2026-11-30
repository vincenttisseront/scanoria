// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/auth/providers (public) : boutons de la page de connexion. Rend les
// fournisseurs OIDC actifs (identifiant, libellé) et la présence d'un annuaire
// LDAP actif (l'identifiant d'annuaire passe par le formulaire). Rien d'autre.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { listProviders } from '../../auth/store'

export default defineEventHandler(async () => {
  const rows = await listProviders(getPool(), { enabledOnly: true })
  return {
    ldap: rows.some(r => r.kind === 'ldap'),
    oidc: rows.filter(r => r.kind === 'oidc').map(r => ({
      id: r.id,
      name: r.name,
      label: typeof r.config.display_name === 'string' ? r.config.display_name : r.name,
    })),
  }
})
