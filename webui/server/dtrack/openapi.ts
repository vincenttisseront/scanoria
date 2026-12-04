// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI du pilotage de Dependency-Track (1.1), repris par
// server/api/openapi.json.get.ts.

import { z } from 'zod'
import { dtrackActionSchema } from './index'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number }

export const DTRACK_OPS: Record<string, Record<string, Op>> = {
  '/api/catalog/modules/{id}/dtrack': {
    get: { summary: 'Dependency-Track management view (id = dependency-track) as published by the helper: version, health and stable reasons, portfolio metrics, Scanoria projects (one Dependency-Track project per Scanoria project, key scanoria-<12 hex>) with their versions and metrics, orphans, other projects (counted only), policies, analysis key validity and rights, last cleanup, pending and last manage-dtrack request. Never a secret; the console never calls Dependency-Track', role: 'viewer' },
    post: { summary: 'Request manage-dtrack {action: sync | cleanup}: sync restores the analysis team and key and publishes the state; cleanup (never automatic; the console asks for confirmation) also deletes the projects tagged scanoria whose Scanoria project no longer exists (the helper reads the project list from the database itself, after the Dependency-Track list) and dated versions beyond the 20 most recent; an untagged project is never touched. 202 {request_id}. E_PRECONDITION (module not healthy and enabled, or no Scanoria project at all), E_HELPER_BUSY. sync is also requested automatically every hour', role: 'admin', body: 'DtrackAction', status: 202 },
  },
}

export function dtrackSchemas(): Record<string, Record<string, unknown>> {
  return {
    DtrackAction: z.toJSONSchema(dtrackActionSchema, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>,
  }
}
