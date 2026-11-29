// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (chantier C, F15, contrat 52) : vue fusionnée des catalogues privés,
// publiée par le helper root (/var/lib/scanoria/catalog/private/modules.json,
// à côté de l'index officiel). Lue sans confiance : un module sans origine
// « private:<nom> » valide est écarté, et un identifiant du catalogue officiel
// n'est jamais remplacé (le module privé qui le porte est signalé « masqué »).

import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { z } from 'zod'
import { MODULE_ID_RE, TIMESTAMP_RE } from '#shared/schemas'

export const PRIVATE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/
export const ORIGIN_RE = /^private:[a-z0-9][a-z0-9-]{0,39}$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const MAX_BYTES = 16 * 1024 * 1024

export interface PublishedCatalog {
  id: string
  name: string
  fingerprint: string | null
  version: number | null
  generated_at: string | null
  published_at: string | null
  modules: number
}

export interface PrivateView {
  catalogs: PublishedCatalog[]
  /** Entrées brutes (manifestes) portant origin et catalog_id, à valider par le lecteur. */
  modules: Record<string, unknown>[]
}

const catalogSchema = z.object({
  id: z.string().regex(UUID_RE),
  name: z.string().regex(PRIVATE_NAME_RE),
  fingerprint: z.string().regex(/^[0-9a-f]{64}$/).nullable().catch(null),
  version: z.number().int().min(0).nullable().catch(null),
  generated_at: z.string().regex(TIMESTAMP_RE).nullable().catch(null),
  published_at: z.string().regex(TIMESTAMP_RE).nullable().catch(null),
  modules: z.number().int().min(0).catch(0),
})

/** Fichier de la vue fusionnée, à côté de l'index officiel. */
export function privateModulesFile(indexPath: string): string {
  return join(dirname(indexPath), 'private', 'modules.json')
}

export async function readPrivateView(indexPath: string): Promise<PrivateView> {
  const empty: PrivateView = { catalogs: [], modules: [] }
  let doc: unknown
  try {
    const buf = await readFile(privateModulesFile(indexPath))
    if (buf.length > MAX_BYTES) return empty
    doc = JSON.parse(buf.toString('utf8'))
  }
  catch {
    return empty
  }
  if (!doc || typeof doc !== 'object' || (doc as { schema?: unknown }).schema !== 1) return empty
  const d = doc as { catalogs?: unknown, modules?: unknown }
  const catalogs: PublishedCatalog[] = []
  for (const c of Array.isArray(d.catalogs) ? d.catalogs.slice(0, 50) : []) {
    const p = catalogSchema.safeParse(c)
    if (p.success) catalogs.push(p.data)
  }
  const names = new Map(catalogs.map(c => [c.id, c.name]))
  const modules: Record<string, unknown>[] = []
  for (const m of Array.isArray(d.modules) ? d.modules.slice(0, 1000) : []) {
    if (!m || typeof m !== 'object' || Array.isArray(m)) continue
    const o = m as Record<string, unknown>
    if (typeof o.id !== 'string' || !MODULE_ID_RE.test(o.id)) continue
    if (typeof o.origin !== 'string' || !ORIGIN_RE.test(o.origin)) continue
    // L'origine doit être celle du catalogue publié dont le module vient.
    if (typeof o.catalog_id !== 'string' || names.get(o.catalog_id) !== o.origin.slice('private:'.length)) continue
    modules.push(o)
  }
  return { catalogs, modules }
}

/**
 * Index officiel + modules privés dont l'identifiant n'est pas officiel ;
 * rend aussi les identifiants privés masqués par un module officiel.
 */
export function mergeModules<T extends { id?: unknown }>(official: T[], extra: T[]): { modules: T[], shadowed: string[] } {
  const ids = new Set(official.map(m => m.id))
  const shadowed = new Set<string>()
  const out = [...official]
  for (const m of extra) {
    if (ids.has(m.id)) shadowed.add(String(m.id))
    else out.push(m)
  }
  return { modules: out, shadowed: [...shadowed].sort((a, b) => a.localeCompare(b)) }
}
