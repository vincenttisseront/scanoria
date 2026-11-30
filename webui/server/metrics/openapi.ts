// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI de la supervision (1.0, chantier D, J10), repris par
// server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const MONITORING_OPS: Record<string, Record<string, Op>> = {
  '/metrics': {
    get: { summary: 'Prometheus text format 0.0.4 (scanoria_* metrics: services and modules health, scan queue, feed ages, verdicts, open findings, backups, sessions, AI tasks, DAST targets, certificates, disks). Bearer token of scope metrics (scm_…), or no token from a declared administration network when allowed; cached 10 s. Not under /api: no session', role: 'public' },
  },
  '/api/system/monitoring': {
    get: { summary: 'Supervision settings: metrics tokens (never their value), access from administration networks, /metrics address and a Prometheus scrape example', role: 'admin' },
    patch: { summary: 'Allow or refuse /metrics without token from the declared administration networks {allow_admin_networks}', role: 'admin' },
  },
  '/api/system/monitoring/tokens': {
    post: { summary: 'New metrics token {name, expires_in_days?} → 201 {token, id, prefix, expires_at}; the value is returned only here, only its SHA-256 is kept', role: 'admin', status: 201 },
  },
  '/api/system/monitoring/tokens/{id}': {
    delete: { summary: 'Revoke a metrics token (refused from the next scrape)', role: 'admin' },
  },
}
