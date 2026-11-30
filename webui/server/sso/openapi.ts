// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI de la connexion unique des modules (1.0, chantier B,
// contrat 56), repris par server/api/openapi.json.get.ts.

import { z } from 'zod'
import { ssoChangeSchema } from './index'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number }

export const SSO_OPS: Record<string, Record<string, Op>> = {
  '/api/catalog/modules/{id}/sso': {
    get: { summary: 'Single sign-on of an installed service module through the console OIDC provider: supported (Dependency-Track only; SonarQube Community Build and free DefectDojo keep local accounts, unsupported_reason), state (active, disabled, error, unavailable, unsupported), reverted (turned off because the provider was removed or changed), active provider name, proposal, last error code, pending request. Issuer, client id and redirect URI for administrators only. Never a secret; the local administrator account always stays valid', role: 'viewer' },
    post: { summary: 'Turn single sign-on on or off, or decline the proposal {enabled, client_id? (public client of the module, PKCE), declined?}; then configure-service-sso {module_id}: the helper reads the active provider and this setting itself, writes the module configuration, restarts it, waits for health and rolls back otherwise. 202 {request_id}; 200 {request_id: null} for a plain decline. E_SSO_PROVIDER (no active OIDC provider), E_SSO_CLIENT (public client needed), E_SSO_UNSUPPORTED, E_HELPER_BUSY', role: 'admin', body: 'SsoChange', status: 202 },
  },
}

export function ssoSchemas(): Record<string, Record<string, unknown>> {
  return {
    SsoChange: z.toJSONSchema(ssoChangeSchema, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>,
  }
}
