// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI des registres surveillés (H10) et de l'export DefectDojo
// (0.10, chantier B), repris par server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const REGISTRY_OPS: Record<string, Record<string, Op>> = {
  '/api/registries': {
    get: { summary: 'Watched registries (H10) with image counts; never the token', role: 'admin' },
    post: { summary: 'Declare a registry {name, kind: harbor|oci|forgejo, base_url (https, no path), username?, token?, include?, exclude?}; token stored encrypted (registry-token); audited', role: 'admin', status: 201 },
  },
  '/api/registries/{id}': {
    patch: { summary: 'Change address, filters, token (null removes it) or enabled state; audited', role: 'admin' },
    delete: { summary: 'Remove a registry, its discovered images, its technical project and its token; audited', role: 'admin' },
  },
  '/api/registries/{id}/discover': { post: { summary: 'Discover repositories, tags and digests now; new digests are queued with the conteneur profile (trigger registry); 502 E_REGISTRY with a code only', role: 'admin' } },
  '/api/registries/{id}/images': { get: { summary: 'Discovered images (query gone=1 for vanished ones): repository, tag, digest, attached project, last scan and verdict', role: 'admin' } },
  '/api/system/defectdojo': { get: { summary: 'DefectDojo export: module state, token present (never its value), counts and latest exports', role: 'admin' } },
  '/api/system/defectdojo/exports/{scanId}/retry': { post: { summary: 'Retry an abandoned (failed) export from zero attempts; audited', role: 'admin' } },
}
