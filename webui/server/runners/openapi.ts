// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI des runners CI (§ 8) et du kit développeur
// (F20), 0.9 chantier D, repris par server/api/openapi.json.get.ts.

import { z } from 'zod'
import { registrationInputSchema } from './registrations'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const RUNNER_OPS: Record<string, Record<string, Op>> = {
  '/api/runners': {
    get: { summary: 'CI runner registrations (§ 8), optionally ?module=<id>: status, refusal reason, unit state and pinned forge addresses published by the helper, last helper request; GitHub billing note (current version, official sources, acceptance). Never a token', role: 'admin' },
    post: { summary: 'Register a CI runner {module_id, forge_id, scope (organisation or owner/repo), labels, token?}. GitHub: private repositories only (public scope → refused public-repository), billing note accepted first (refused billing-unverified), fine-grained token required. Forgejo: registration token fetched from the forge when token is omitted. Refusals are recorded and answered 200; an accepted registration is sent to the helper (register-runner) and answered 202 {registration, request_id}', role: 'admin', body: 'RunnerRegistrationCreate', status: 202 },
  },
  '/api/runners/{id}': { delete: { summary: 'Remove a CI runner: removed from the forge when it allows it, then unregister-runner (unit stopped, user and token deleted, egress rule closed); 202 {registration, request_id}', role: 'admin', status: 202 } },
  '/api/runners/{id}/jobs': { get: { summary: 'Recent jobs of the runner scope (repository scopes only), read from the forge; {jobs, error}', role: 'admin' } },
  '/api/runners/billing': { post: { summary: 'Accept the current GitHub billing note {version, accept: true}; required before any GitHub runner registration; audited', role: 'admin', body: 'RunnerBillingAccept' } },
  '/api/projects/{id}/devkit': { get: { summary: 'Developer kit (F20) of a project, versioned with the appliance: one POSIX sh installer writing a gitleaks pre-commit hook with the project configuration (approved exceptions, gitleaks pinned by version and image digest), the local scanoria-scan client and its secret-free project settings, and VS Code SARIF reading settings; ?format=json lists the files instead. No secret, ever', role: 'viewer' } },
}

const json = (s: z.ZodType) => z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>

export function runnerSchemas(): Record<string, Record<string, unknown>> {
  return {
    RunnerRegistrationCreate: json(registrationInputSchema),
    RunnerBillingAccept: {
      type: 'object', additionalProperties: false, required: ['version', 'accept'],
      properties: { version: { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' }, accept: { const: true } },
    },
  }
}
