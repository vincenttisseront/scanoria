// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A, contrat 55) : identité rendue par un fournisseur.

export interface ExternalIdentity {
  /** Identifiant stable chez le fournisseur (LDAP : entryUUID, objectGUID ou DN ; OIDC : sub). */
  subject: string
  username: string
  email?: string | null
  displayName?: string | null
  groups: string[]
}
