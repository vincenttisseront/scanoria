// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI du chantier C de la 0.9 (H8 Renovate, I4 correctif IA
// vérifié, I13 évaluation), repris par server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const REMEDIATION_OPS: Record<string, Record<string, Op>> = {
  '/api/projects/{id}/remediations': {
    get: { summary: 'Remediation pull requests of a project (H8 Renovate, I4 verified AI fixes): state, package or finding, verified diff, verification result, branch and PR link; ?state filters, ?limit ≤ 200. The appliance never merges any of them', role: 'viewer' },
  },
  '/api/projects/{id}/remediations/renovate': {
    post: { summary: 'Run Renovate CE now for the project (H8) instead of waiting for the daily pass: one PR at most per vulnerable dependency, prioritised by H3; 409 E_REMEDIATION_UNAVAILABLE without a healthy module, usable forge or vulnerable dependency, or while a run is pending. Audited', role: 'operator' },
  },
  '/api/findings/{id}/fix': {
    get: { summary: 'AI fix of a finding (I4): latest propose-fix task, remediation state (proposed, verifying, verified, rejected, open, merged, closed, error), verified diff and draft PR', role: 'viewer' },
    post: { summary: 'Ask for an AI fix of a SAST, IaC, Dockerfile or workflow finding (I4), interactive priority. The fix is shown only once the scanner, replayed on the fixed code in a disposable container, no longer reports the finding and reports nothing new in the changed files; it then becomes a draft PR labelled « proposé par IA », never merged. 409 without connector, for an « ai opt-out » project or with an active fix; 422 for a finding without fix. Audited', role: 'operator' },
  },
}

export function remediationSchemas(): Record<string, Record<string, unknown>> {
  return {}
}
