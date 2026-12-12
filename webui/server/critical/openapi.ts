// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI du chemin critique (P1, 1.2), repris par server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const CRITICAL_OPS: Record<string, Record<string, Op>> = {
  '/api/projects/{id}/critical': {
    get: { summary: 'Critical path of the project (P1), computed without AI after each scan: per zone (Z1 exposure, Z2 authentication, Z3 data and secrets, Z4 dangerous sinks, Z5 reachable dependencies, Z6 build and CI, Z7 delivery, Z8 AI and agents) the full count and up to 100 files or dependencies with the signal that placed them there; index coverage (tree list, surface-index, reach-index); open findings of that scan with criticality ≥ 2. Read only; never changes a verdict', role: 'viewer' },
  },
}
