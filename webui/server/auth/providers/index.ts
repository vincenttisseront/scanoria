// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0, contrat 55 : fournisseurs d'identité de la console.
// - IdentityProvider : `kind`, `test(config, credentials, input)`,
//   `authenticate` (LDAP), `begin` / `complete` (OIDC), qui rendent
//   { subject, username, email?, displayName?, groups[] } ;
// - resolveRole(groups, group_roles) : rôle le plus élevé ou null (refus) ;
// - getActiveOidcProvider(db) : fournisseur OIDC actif, réutilisé par la
//   connexion unique des modules (chantier B). Il ne rend que l'identifiant
//   du credential : le secret est déchiffré côté helper seulement.

import type { Queryable } from '../../utils/db'
import { ldapConfigSchema, oidcConfigSchema, type LdapConfig, type OidcConfig } from '../config'
import { IdpError } from '../errors'
import type { GroupRole } from '../roles'
import { ldapAuthenticate } from './ldap'
import { oidcBegin, oidcCheck, oidcComplete, type OidcBegin, type OidcComplete } from './oidc'
import type { ExternalIdentity } from './types'

export { resolveRole } from '../roles'
export type { ExternalIdentity } from './types'

export interface ProviderCredentials {
  /** Mot de passe de liaison LDAP ou secret client OIDC, déchiffré ; null si absent. */
  secret: string | null
}

export interface TestInput {
  username?: string
  password?: string
}

export interface IdentityProvider<C> {
  kind: 'ldap' | 'oidc'
  parse: (raw: unknown) => C
  /**
   * LDAP : connexion complète de l'administrateur qui saisit la configuration.
   * OIDC : découverte et clés seulement (null) ; la connexion réelle passe par begin/complete.
   */
  test: (config: C, credentials: ProviderCredentials, input: TestInput) => Promise<ExternalIdentity | null>
  authenticate?: (config: C, credentials: ProviderCredentials, username: string, password: string) => Promise<ExternalIdentity>
  begin?: (config: C, redirectUri: string) => Promise<OidcBegin>
  complete?: (config: C, credentials: ProviderCredentials, p: OidcComplete) => Promise<ExternalIdentity>
}

export const ldapProvider: IdentityProvider<LdapConfig> = {
  kind: 'ldap',
  parse: raw => ldapConfigSchema.parse(raw),
  test: async (config, credentials, input) => {
    if (!input.username || !input.password) throw new IdpError('E_IDP_BAD_PASSWORD')
    return ldapAuthenticate(config, credentials.secret, input.username, input.password)
  },
  authenticate: (config, credentials, username, password) => ldapAuthenticate(config, credentials.secret, username, password),
}

export const oidcProvider: IdentityProvider<OidcConfig> = {
  kind: 'oidc',
  parse: raw => oidcConfigSchema.parse(raw),
  test: async (config) => {
    await oidcCheck(config)
    return null
  },
  begin: (config, redirectUri) => oidcBegin(config, redirectUri),
  complete: (config, credentials, p) => oidcComplete(config, credentials.secret, p),
}

export interface ActiveOidcProvider {
  id: string
  name: string
  issuer: string
  clientId: string
  /** Credential « idp-secret » (null : client public). Jamais la valeur. */
  credentialId: string | null
  groupsClaim: string
  scopes: string[]
  ca: string | null
  groupRoles: GroupRole[]
}

/** Contrat 55 : fournisseur OIDC actif (au plus un), ou null. */
export async function getActiveOidcProvider(db: Queryable): Promise<ActiveOidcProvider | null> {
  const { rows } = await db.query<{ id: string, name: string, config: unknown, credential_id: string | null, group_roles: GroupRole[] }>(
    `SELECT id::text, name, config, credential_id::text, group_roles FROM auth_providers WHERE kind = 'oidc' AND enabled LIMIT 1`)
  const row = rows[0]
  if (!row) return null
  const parsed = oidcConfigSchema.safeParse(row.config)
  if (!parsed.success) return null
  const c = parsed.data
  return {
    id: row.id, name: row.name, issuer: c.issuer, clientId: c.client_id, credentialId: row.credential_id,
    groupsClaim: c.groups_claim, scopes: c.scopes, ca: c.ca ?? null, groupRoles: row.group_roles,
  }
}
