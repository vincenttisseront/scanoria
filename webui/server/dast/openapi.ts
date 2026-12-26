// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI des cibles DAST (0.10, chantier A, § 6.5),
// repris par server/api/openapi.json.get.ts.

import { z } from 'zod'
import { activeConfirmSchema, manualRecetteSchema, targetAuthSchema, targetBodySchema } from './targets'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const DAST_OPS: Record<string, Record<string, Op>> = {
  '/api/dast/targets': {
    get: { summary: 'Authorized DAST targets (§ 6.5), optionally ?project_id=<uuid> (targets of that project and global ones) and include_removed=true: owner, attestation, kind and expiry, mode (passive by default, active only once confirmed), pinned addresses, last helper request. Authentication: header name and hint only, never the value', role: 'viewer' },
    post: { summary: 'Declare an authorized target {name, url, owner, attestation, kind?, expires_at? (ephemeral, at most 30 days), project_id?, llm_app?, auth? {header, value}}. Human administrators only (agent and bot accounts refused 403 not-human); always passive; the authentication is encrypted at once and never returned; the helper resolves and pins the addresses (resolve-dast-target) → 202 {target, request_id}', role: 'admin', body: 'DastTargetCreate', status: 202 },
  },
  '/api/dast/targets/{id}': {
    get: { summary: 'One DAST target (never the authentication value)', role: 'viewer' },
    delete: { summary: 'Remove a target: authentication deleted, root record withdrawn by the helper; nothing is scanned against it any more → 202', role: 'admin', status: 202 },
  },
  '/api/dast/targets/{id}/state': { post: { summary: 'Suspend or resume a target {state: active|suspended}; an expired target cannot be resumed → 202', role: 'admin', status: 202 } },
  '/api/dast/targets/{id}/active': {
    post: { summary: 'Switch a target to active mode after the console confirmation modal {confirm: true, url} (url must match the target, addresses must be pinned); audited with the pinned addresses → 202', role: 'admin', body: 'DastActiveConfirm', status: 202 },
    delete: { summary: 'Back to passive mode → 202', role: 'admin', status: 202 },
  },
  '/api/dast/targets/{id}/recette': { post: { summary: '1.1.41: use an ephemeral target declared by hand as a test environment (recette) without the deployment chain {url (typed again, must match), not_production: true, confirm: true, ttl_minutes? (15 to 1440, default 240)}. Human administrators only; the target must be ephemeral, active and resolved (permanent targets refused 409 recette-permanent); its expiry becomes now + ttl (never later than the declared one), its origin recette and its mode active, confirmed by that administrator; audited → 202', role: 'admin', body: 'DastManualRecette', status: 202 } },
  '/api/dast/targets/{id}/resolve': { post: { summary: 'Resolve the target name again {accept_change?}; a changed resolution never widens access until an administrator accepts it (accept_change: true) → 202', role: 'admin', status: 202 } },
  '/api/dast/targets/{id}/auth': { put: { summary: 'Replace or clear the target authentication {auth: {header, value} | null}; encrypted, never returned', role: 'admin', body: 'DastTargetAuth' } },
  '/api/dast/targets/{id}/scans': { post: { summary: 'Run a DAST scan (profile dast, trigger dast, never merged) {project_id? (required for a global target), ref?, mode? (passive by default; active needs an administrator and a confirmed target)}; refusals 409 with reason (target-suspended, target-expired, target-unresolved, mode-not-confirmed, project-no-send…) → 202 {scan_id, number, url}', role: 'operator', status: 202 } },
  '/api/applications': { get: { summary: '1.6.0: online applications (declared DAST targets) with their last finished test, how far it reached the application (reached, filtered, auth-required, blocked, degraded, unreachable) and the open findings of the last conclusive test (null, never 0, when no test ever reached it)', role: 'viewer' } },
  '/api/applications/{id}': { get: { summary: '1.6.0: one online application: access of each module (rate, probes, refused probes, response times), its last 20 tests, and (1.6.3) the last comparison of the routes of the code with those online (routes, null when the online-check module never ran), and (1.6.4) the last TLS reading (tls: protocols, weak ciphers, flaws, certificate; a null value means not checked), the last DNS reading (dns), (1.6.5) the last survey of the served scripts (scripts: libraries with their known flaws, scripts not read or not recognised, third-party hosts), (1.6.6) the last check of sessions and rights by role (roles: pages of one account asked with the other, session cookies, duration, sign-out), the second test account (second_account), (1.6.7) the last test of the API from its description (api: state of each operation, defects, GraphQL), (1.6.18) the version online compared with the releases (version: state validated, compatible, modified, older, refused, unscanned, unlisted or unknown; unknown never means compliant) and the installed check modules (ready)', role: 'viewer' } },
  '/api/applications/{id}/changes': { get: { summary: '1.6.2: what changed in one test ?scan_id=<uuid> compared, tool by tool, with its previous test that reached the application in the same mode; findings are reported gone only by a tool that saw the whole application', role: 'viewer' } },
  '/api/applications/{id}/account': {
    put: { summary: '1.6.7: test account replayed by the confined browser before each test {username, password?, login_path, marker}; without password the stored one is kept for the same username. The password is never returned. Human administrators only, audited', role: 'admin' },
    delete: { summary: '1.6.2: removes the test account and erases its password (and, 1.6.15, the second account with it). Human administrators only, audited', role: 'admin' },
  },
  '/api/applications/{id}/second-account': {
    put: { summary: '1.6.15: second test account, used only by the roles-check module to compare access rights {username, password?, login_path, marker, rights: lower | same}. Needs a first account with another username (E_VALIDATION first-account-required, same-account). The password is never returned. Human administrators only, audited', role: 'admin' },
    delete: { summary: '1.6.15: removes the second test account and erases its password. Human administrators only, audited', role: 'admin' },
  },
  '/api/applications/{id}/cve-checks': { post: { summary: '1.6.17: targeted read-only check of the exploited vulnerabilities (watch, W13) that affect the project of the application: only their Nuclei templates run. 409 with reason (nuclei-missing, no-exploited-cve, already-running, or a target refusal) → 202 {scan_id, number, count}. Human operators only, audited', role: 'operator', status: 202 } },
  '/api/applications/{id}/version-source': { put: { summary: '1.6.18: address where the application announces its version {source: {path, key} | null}; null: the appliance looks for it by itself. Human operators only, audited', role: 'operator' } },
  '/api/applications/{id}/monitoring': { put: { summary: '1.6.2: weekly read-only monitoring {enabled, hour_from, hour_to} (start hours, appliance time; equal hours: any time). Human operators only, audited', role: 'operator' } },
  '/api/projects/{id}/dast-readiness': { get: { summary: '1.1.40: DAST preparation of a scan launch ?profile=<slug>: whether the profile covers dast, installed DAST modules with their target constraints, active targets of the project (resolved, active mode confirmed), AI connector state → {covers_dast, ai_connector, modules, targets, default_target_id}', role: 'operator' } },
}

const json = (s: z.ZodType) => z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>

export function dastSchemas(): Record<string, Record<string, unknown>> {
  return {
    DastTargetCreate: json(targetBodySchema),
    DastActiveConfirm: json(activeConfirmSchema),
    DastManualRecette: json(manualRecetteSchema),
    DastTargetAuth: json(z.strictObject({ auth: targetAuthSchema.nullable() })),
  }
}
