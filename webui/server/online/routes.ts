// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T4 (1.6.9) : routes du code transmises au module online-check, et dernier
// relevé d'une application.

import { readModulesState } from '../utils/catalog'
import { getConfig } from '../utils/config'
import type { Queryable } from '../utils/db'
import { parseRoutes, type RoutesReport } from '#shared/online-routes'
import type { ScanJob } from '../scans/contract'

export const ONLINE_CHECK = 'online-check'
const MAX_ITEMS = 400
/** Une variable d'environnement ne dépasse pas 128 Kio ; marge pour l'échappement. */
const MAX_BYTES = 96 * 1024

type Routes = NonNullable<NonNullable<ScanJob['dast']>['routes']>

/** Routes de la dernière cartographie du projet (surface-index, I22) ; null : aucune cartographie. */
export async function codeRoutes(db: Queryable, projectId: string): Promise<Routes | null> {
  const { rows } = await db.query<{ commit_sha: string, routes: unknown, openapi: unknown }>(
    `SELECT commit_sha, data->'routes' AS routes, data->'openapi' AS openapi FROM attack_surfaces
      WHERE project_id = $1 ORDER BY created_at DESC, id LIMIT 1`, [projectId])
  const r = rows[0]
  if (!r) return null
  const items: Routes['items'] = []
  const seen = new Set<string>()
  let bytes = 0
  // Les routes du code d'abord, puis celles que seule la description OpenAPI du dépôt annonce.
  for (const v of [...(Array.isArray(r.routes) ? r.routes : []), ...(Array.isArray(r.openapi) ? r.openapi : [])] as Partial<Routes['items'][number]>[]) {
    const key = `${v.method} ${v.path}`
    if (!v.method || !v.path || !/^\/(?!\/)\S*$/.test(v.path) || seen.has(key)) continue
    const item = { method: v.method, path: v.path, ...(v.auth ? { auth: v.auth } : {}) }
    bytes += Buffer.byteLength(JSON.stringify(item)) + 1
    if (items.length >= MAX_ITEMS || bytes > MAX_BYTES) break
    seen.add(key)
    items.push(item)
  }
  return { commit: r.commit_sha, items }
}

export interface RoutesView extends RoutesReport { scan_id: string, scan_number: number, at: string }

/** Dernier relevé de l'application ; null : le module n'a encore rien relevé. */
export async function lastRoutes(db: Queryable, targetId: string): Promise<RoutesView | null> {
  const { rows } = await db.query<{ id: string, number: number, at: Date, data: unknown }>(
    `SELECT s.id::text, s.number, COALESCE(s.finished_at, s.queued_at) AS at, f.data
       FROM dast_facts f JOIN scans s ON s.id = f.scan_id
      WHERE s.dast_target_id = $1 AND f.kind = 'routes' ORDER BY s.queued_at DESC, s.number DESC LIMIT 1`, [targetId])
  const r = rows[0]
  const report = r ? parseRoutes(r.data) : null
  return r && report ? { ...report, scan_id: r.id, scan_number: r.number, at: r.at.toISOString() } : null
}

/** Parmi ces modules, ceux installés et actifs ; pour les autres, l'écran dit quoi installer. */
export async function readyModules(ids: string[]): Promise<string[]> {
  const state = await readModulesState(getConfig().modulesStateFile).catch(() => null)
  return ids.filter(id => state?.modules.some(m => m.id === id && m.enabled && m.status === 'healthy'))
}
