// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI de l'identité de la console (1.0, chantier A : LDAP/AD et
// OIDC), repris par server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const IDENTITY_OPS: Record<string, Record<string, Op>> = {
  '/api/auth/login': { post: { summary: 'Login with a local account, or with an LDAP/AD directory account when no local account has this username; sets the session cookie; same 401 E_INVALID_CREDENTIALS for any failure (reason in the audit log only)', role: 'public', body: 'Login' } },
  '/api/auth/providers': { get: { summary: 'Login page buttons: active OIDC providers {id, name, label} and whether an LDAP directory is active; nothing else', role: 'public' } },
  '/api/auth/oidc/{id}/start': { get: { summary: 'Redirect (302) to the active OIDC provider: authorization code with PKCE S256, state and nonce bound to a one-time browser cookie (10 min); query next=/path', role: 'public', status: 302 } },
  '/api/auth/oidc/callback': { get: { summary: 'OIDC redirect URI: one-time flow, code exchanged, ID token verified (RS256/ES256, JWKS, iss, aud, azp, exp, nonce), role read from the groups claim, account provisioned or found, session opened; always redirects to the console (?sso=ok|denied|error)', role: 'public', status: 302 } },
  '/api/system/identity': { get: { summary: 'Identity providers (never a secret: presence and hint only), linked identities, OIDC redirect URI to declare, number of active local administrators (fallback accounts)', role: 'admin' } },
  '/api/system/identity/providers': {
    post: { summary: 'Declare a provider {kind: ldap|oidc, name, config, group_roles [{group, role}], secret?}; LDAPS only; bind password (ldap-bind) or client secret (idp-secret) stored encrypted; created disabled; audited', role: 'admin', status: 201 },
  },
  '/api/system/identity/providers/{id}': {
    patch: { summary: 'Change config, group_roles or secret (null removes an OIDC client secret); a new config or secret disables the provider until the next successful test; audited', role: 'admin' },
    delete: { summary: 'Remove the provider, its linked identities and its secret; external accounts left without identity are deactivated and their sessions revoked; audited', role: 'admin' },
  },
  '/api/system/identity/providers/{id}/test': { post: { summary: 'Test by the administrator: LDAP {username, password} real login (never stored nor logged) → role and groups; OIDC {} → discovery and keys checked, then {redirect} to log in at the provider (result recorded on return); audited', role: 'admin' } },
  '/api/system/identity/providers/{id}/enable': { post: { summary: 'Enable {enabled: true} only after a successful test by this administrator since the last config change (409 E_IDP_NOT_TESTED); at most one active OIDC provider (409 E_IDP_OIDC_ACTIVE); disable any time; audited', role: 'admin' } },
  '/api/system/identity/identities': { post: { summary: 'Explicitly link an external identity to an existing account {user_id, provider_id, subject | username (LDAP lookup)}; a linked local account becomes external (password removed, sessions revoked); refused for the last active local administrator (409 E_LAST_ADMIN); audited', role: 'admin', status: 201 } },
  '/api/system/identity/identities/{id}': { delete: { summary: 'Unlink an identity; an external account left without identity is deactivated; audited', role: 'admin' } },
}
