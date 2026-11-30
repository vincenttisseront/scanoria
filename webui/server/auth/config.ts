// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : configuration des fournisseurs d'identité, validée par
// zod. La configuration ne contient jamais de secret (colonne config de
// auth_providers, migration 025) : le mot de passe de liaison LDAP
// (« ldap-bind ») et le secret client OIDC (« idp-secret ») sont des
// credentials chiffrés, passés à part dans le champ « secret » des requêtes.
// Clés OIDC partagées avec le chantier B (connexion unique des modules) :
// issuer, client_id, groups_claim, scopes, ca.

import { z } from 'zod'
import { isValidFilterTemplate } from './ldap-filter'

export const PROVIDER_NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/
const DN_RE = /^[^\0\r\n]{1,1024}$/
const ATTR_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/
const CLAIM_RE = /^[A-Za-z0-9_:/-]{1,64}(\.[A-Za-z0-9_:/-]{1,64}){0,4}$/
const PEM_RE = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/

/** AC propre facultative (certificats PEM publics, jamais une clé privée). */
const caSchema = z.string().max(12_288).refine((v) => {
  const blocks = v.trim().split(/(?<=-----END CERTIFICATE-----)\s*/).filter(Boolean)
  return blocks.length >= 1 && blocks.length <= 5 && blocks.every(b => PEM_RE.test(b))
}, { message: 'pem' })

/** ldaps://hôte[:port] seulement : jamais de LDAP en clair ni de STARTTLS. */
export function parseLdapsUrl(raw: string): { host: string, port: number } | null {
  let u: URL
  try {
    u = new URL(raw)
  }
  catch {
    return null
  }
  if (u.protocol !== 'ldaps:' || u.username || u.password || u.search || u.hash || (u.pathname && u.pathname !== '/')) return null
  if (!u.hostname || raw.length > 255) return null
  const port = u.port ? Number(u.port) : 636
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return { host: u.hostname.replace(/^\[|\]$/g, ''), port }
}

export const DEFAULT_LDAP_USER_FILTER = '(&(|(objectClass=person)(objectClass=user))(|(uid={username})(sAMAccountName={username})))'
export const DEFAULT_LDAP_GROUP_FILTER = '(|(member={dn})(uniqueMember={dn}))'

export const ldapConfigSchema = z.strictObject({
  url: z.string().refine(v => parseLdapsUrl(v) !== null, { message: 'ldaps' }),
  ca: caSchema.optional(),
  bind_dn: z.string().regex(DN_RE),
  user_base: z.string().regex(DN_RE),
  user_filter: z.string().refine(v => isValidFilterTemplate(v, '{username}'), { message: 'filter' }).default(DEFAULT_LDAP_USER_FILTER),
  /** Vide : uid, puis sAMAccountName (AD), puis cn, selon ce que l'entrée porte. */
  username_attribute: z.string().regex(ATTR_RE).optional(),
  name_attribute: z.string().regex(ATTR_RE).default('displayName'),
  email_attribute: z.string().regex(ATTR_RE).default('mail'),
  /** memberOf : attribut de l'entrée (AD, OpenLDAP avec overlay) ; search : recherche des groupes. */
  group_mode: z.enum(['memberOf', 'search']).default('memberOf'),
  group_base: z.string().regex(DN_RE).optional(),
  group_filter: z.string().refine(v => isValidFilterTemplate(v), { message: 'filter' }).default(DEFAULT_LDAP_GROUP_FILTER),
  timeout_s: z.number().int().min(1).max(30).default(10),
  /** Synchronisation quotidienne légère (comptes disparus, rôles) : active par défaut. */
  sync: z.boolean().default(true),
}).refine(c => c.group_mode !== 'search' || !!c.group_base, { message: 'group_base', path: ['group_base'] })

export type LdapConfig = z.infer<typeof ldapConfigSchema>

/** URL d'émetteur OIDC : HTTPS, sans identifiants, requête ni fragment ; « / » final retiré. */
export function normalizeIssuer(raw: string): string | null {
  let u: URL
  try {
    u = new URL(raw.trim())
  }
  catch {
    return null
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || raw.length > 255) return null
  // Avant normalisation : « .. » et « . » seraient silencieusement résolus par URL.
  if (raw.trim().split('/').some(s => s === '..' || s === '.')) return null
  return `${u.origin}${u.pathname.replace(/\/+$/, '')}`
}

export const oidcConfigSchema = z.strictObject({
  issuer: z.string().refine(v => normalizeIssuer(v) !== null, { message: 'https' }).transform(v => normalizeIssuer(v)!),
  client_id: z.string().min(1).max(255).regex(/^[\x21-\x7e]+$/),
  scopes: z.array(z.string().regex(/^[\x21\x23-\x5b\x5d-\x7e]{1,64}$/)).min(1).max(10).default(['openid', 'profile', 'email'])
    .refine(s => s.includes('openid'), { message: 'openid' }),
  groups_claim: z.string().regex(CLAIM_RE).default('groups'),
  username_claim: z.string().regex(CLAIM_RE).default('preferred_username'),
  email_claim: z.string().regex(CLAIM_RE).default('email'),
  name_claim: z.string().regex(CLAIM_RE).default('name'),
  /** Libellé du bouton de la page de connexion (défaut : le nom du fournisseur). */
  display_name: z.string().min(1).max(64).regex(/^[^<>\0\r\n]+$/).optional(),
  ca: caSchema.optional(),
})

export type OidcConfig = z.infer<typeof oidcConfigSchema>

export const groupRolesSchema = z.array(z.strictObject({
  group: z.string().trim().min(1).max(1024).regex(/^[^\0\r\n]+$/),
  role: z.enum(['viewer', 'operator', 'admin']),
})).max(100)

/**
 * Annuaire LDAP : groupes désignés par leur DN complet. Un nom court (« admins »)
 * correspondrait au premier RDN de n'importe quel groupe homonyme, dans n'importe
 * quelle OU (groupe créé en libre-service, autre branche de l'annuaire).
 */
export const ldapGroupRolesSchema = groupRolesSchema.refine(
  list => list.every(g => /^[a-z][a-z0-9-]*=[^,]+,.+=/i.test(g.group)),
  { message: 'ldap groups must be full DNs' },
)

/** Secret facultatif (mot de passe de liaison ou secret client) : jamais stocké en clair. */
const secretSchema = z.string().min(1).max(4096)

export const providerCreateSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('ldap'), name: z.string().regex(PROVIDER_NAME_RE), config: ldapConfigSchema, group_roles: ldapGroupRolesSchema.default([]), secret: secretSchema }),
  z.strictObject({ kind: z.literal('oidc'), name: z.string().regex(PROVIDER_NAME_RE), config: oidcConfigSchema, group_roles: groupRolesSchema.default([]), secret: secretSchema.optional() }),
])
export type ProviderCreate = z.infer<typeof providerCreateSchema>

export const providerUpdateSchema = z.strictObject({
  config: z.record(z.string(), z.unknown()).optional(),
  group_roles: groupRolesSchema.optional(),
  /** null : retire le secret (client OIDC public) ; absent : inchangé. */
  secret: secretSchema.nullable().optional(),
})

export const providerTestSchema = z.strictObject({
  username: z.string().min(1).max(256).optional(),
  password: z.string().min(1).max(1024).optional(),
})

export const enableSchema = z.strictObject({ enabled: z.boolean() })

export const linkSchema = z.strictObject({
  user_id: z.number().int().positive(),
  provider_id: z.uuid(),
  subject: z.string().min(1).max(512).regex(/^[^\0\r\n]+$/).optional(),
  /** LDAP : identifiant recherché dans l'annuaire par le compte de liaison. */
  username: z.string().min(1).max(256).optional(),
}).refine(v => !!v.subject !== !!v.username, { message: 'subject-or-username' })

export function parseConfig(kind: 'ldap' | 'oidc', raw: unknown): LdapConfig | OidcConfig {
  return kind === 'ldap' ? ldapConfigSchema.parse(raw) : oidcConfigSchema.parse(raw)
}
