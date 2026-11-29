// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI de la 0.10 (chantier E) : surface d'attaque
// (I22, contrat 53) et recette éphémère avant production (J14, contrat 54),
// repris par server/api/openapi.json.get.ts.

import { z } from 'zod'
import { recetteDeclareSchema, recetteReportSchema } from '../deploy/recette'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const SURFACE_OPS: Record<string, Record<string, Op>> = {
  '/api/projects/{id}/surface': {
    get: { summary: 'Attack surface of the last scanned commit (I22), read without running anything: frameworks, HTTP routes, OpenAPI operations, ports, forms (field names only; never a code excerpt); AI proposals (targets, priority paths, passive DAST profile, LLM scenarios) marked with the model and its digest when the connector is active, revalidated on read; DAST targets already declared for the project. Proposals never declare a target', role: 'viewer' },
  },
  '/api/projects/{id}/surface/proposals': {
    post: { summary: 'Ask the AI again for target proposals on the last map (interactive priority) → {task_id}; 409 E_SURFACE_NONE without a map, E_SURFACE_AI_UNAVAILABLE without connector or for a project that sends nothing to the AI; audited', role: 'operator' },
  },
  '/api/projects/{id}/recette': {
    post: { summary: 'Report from the test-environment CD (J14) for the release scan scan_id: {scan_id, url} creates an ephemeral passive DAST target only if url matches the pattern declared by an administrator (201 {target_id, url, expires_at}; 200 if already reported; 422 E_RECETTE_URL outside the pattern, audited), {scan_id, state: "destroyed"} expires it (200 {expired}). API token of the project (scope scan:create), CI OIDC token or operator session: a non-human identity can report a URL, never declare a target', role: 'operator', body: 'RecetteReport', token: true },
  },
  '/api/deploy/targets/{id}/recette': {
    put: { summary: 'Declare or replace the test-environment policy of a release cd-trigger target {url_pattern (DNS name, "*" only as the whole first label, no IP address, no credentials, query or fragment), owner, attestation, ttl_minutes (15–1440, default 120)}: the CD then deploys to an ephemeral test environment, a passive DAST scan runs there and production starts only if it passes. Human administrator signed in in person only: API token, OIDC token and agent or bot accounts refused 403 E_NOT_HUMAN; audited with the attestation digest', role: 'admin', body: 'RecettePolicy' },
    delete: { summary: 'Remove the test-environment policy: later releases are deployed without it (human administrator only)', role: 'admin' },
  },
}

const json = (s: z.ZodType) => z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>

export function surfaceSchemas(): Record<string, Record<string, unknown>> {
  return {
    RecettePolicy: json(recetteDeclareSchema),
    RecetteReport: json(recetteReportSchema),
  }
}
