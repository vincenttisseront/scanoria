// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins OpenAPI du chemin critique (P1, P2, P3, 1.2), repris par server/api/openapi.json.get.ts.

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number, token?: boolean }

export const CRITICAL_OPS: Record<string, Record<string, Op>> = {
  '/api/projects/{id}/critical': {
    get: { summary: 'Critical path of the project (P1), computed without AI after each scan: per zone (Z1 exposure, Z2 authentication, Z3 data and secrets, Z4 dangerous sinks, Z5 reachable dependencies, Z6 build and CI, Z7 delivery, Z8 AI and agents) the full count and up to 100 files or dependencies with the signal that placed them there; index coverage (tree list, surface-index, reach-index); open findings of that scan with criticality ≥ 2 or caught in a toxic chain (P3, C1–C6), and chain counts. Read only; changes a verdict only through the optional gate rules critical_* (off by default)', role: 'viewer' },
  },
  '/api/findings/{id}/attack-paths': {
    get: { summary: 'Attack paths of a finding (P2) in its latest scan, computed without AI: HTTP route found by surface-index (method, path, file, line, authentication guard seen or not seen in that file), files linked by internal imports (reach-index) up to the file of a SAST finding or to a file importing the component of a dependency finding; at most 3 paths, unguarded routes and short chains first. Also the toxic chains C1–C6 the finding carries (P3), with their evidence. A static presumption: never changes severity or score; enters the verdict only through the optional gate rule critical_chains_block (off by default)', role: 'viewer' },
  },
}
