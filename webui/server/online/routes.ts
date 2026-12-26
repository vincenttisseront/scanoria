// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T4 (1.6.3) : routes du code transmises au module online-check ; modules des
// contrôles en ligne installés.

import { readModulesState } from '../utils/catalog'
import { getConfig } from '../utils/config'
import type { Queryable } from '../utils/db'
import type { ScanJob } from '../scans/contract'

export const ONLINE_CHECK = 'online-check'
/** Seul module qui reçoit le second compte de test (1.6.15, T6). */
export const ROLES_CHECK = 'roles-check'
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

/** Parmi ces modules, ceux installés et actifs ; pour les autres, l'écran dit quoi installer. */
export async function readyModules(ids: string[]): Promise<string[]> {
  const state = await readModulesState(getConfig().modulesStateFile).catch(() => null)
  return ids.filter(id => state?.modules.some(m => m.id === id && m.enabled && m.status === 'healthy'))
}
