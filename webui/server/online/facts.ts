// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Relevés des contrôles en ligne (dast_facts) : quel module en produit lequel,
// et le dernier relevé d'une application.

import type { Queryable } from '../utils/db'
import { parseRoutes, type FactKind } from '#shared/online-routes'
import { parseApi } from '#shared/online-api'
import { parseCves } from '#shared/online-cves'
import { parseRoles } from '#shared/online-roles'
import { parseScripts } from '#shared/online-scripts'
import { parseTls } from '#shared/online-tls'
import { parseVersion } from '#shared/online-version'

/** Module qui produit chaque relevé : écrit par un autre, il n'est pas gardé. */
export const FACT_MODULE: Record<FactKind, string> = { routes: 'online-check', tls: 'sslyze', scripts: 'web-scripts', roles: 'roles-check', api: 'schemathesis', cves: 'nuclei', version: 'online-check' }
const PARSERS = { routes: parseRoutes, tls: parseTls, scripts: parseScripts, roles: parseRoles, api: parseApi, cves: parseCves, version: parseVersion } as const

export interface FactSource { scan_id: string, scan_number: number, at: string }
type Fact<K extends FactKind> = NonNullable<ReturnType<(typeof PARSERS)[K]>>

/** Relevés contenus dans la sortie d'un module, revalidés. */
export function onlineFacts(moduleId: string, online: Record<string, unknown>): { kind: FactKind, data: object }[] {
  return (Object.keys(FACT_MODULE) as FactKind[]).flatMap((kind) => {
    const data = FACT_MODULE[kind] === moduleId ? PARSERS[kind](online[kind]) : null
    return data ? [{ kind, data }] : []
  })
}

/** Dernier relevé de l'application ; null : le module n'a encore rien relevé. */
export async function lastFact<K extends FactKind>(db: Queryable, targetId: string, kind: K): Promise<(Fact<K> & FactSource) | null> {
  const { rows } = await db.query<{ id: string, number: number, at: Date, data: unknown }>(
    `SELECT s.id::text, s.number, COALESCE(s.finished_at, s.queued_at) AS at, f.data
       FROM dast_facts f JOIN scans s ON s.id = f.scan_id
      WHERE s.dast_target_id = $1 AND f.kind = $2 ORDER BY s.queued_at DESC, s.number DESC LIMIT 1`, [targetId, kind])
  const r = rows[0]
  const report = r ? PARSERS[kind](r.data) as Fact<K> | null : null
  return r && report ? { ...report, scan_id: r.id, scan_number: r.number, at: r.at.toISOString() } : null
}
