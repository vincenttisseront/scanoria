// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.40 : préparation du DAST au lancement d'une analyse. La console dit, avant
// le lancement, quels modules DAST installés tourneront avec la cible et le mode
// choisis, et ce qui manque aux autres (cible, application LLM, mode actif,
// recette, connecteur IA), au lieu de les laisser sauter en silence par le
// runner. Mêmes règles que aidast.refusal (contraintes scan.dast du manifeste,
// échec fermé sur un bloc mal formé) ; le runner reste seul juge au lancement.

import { z } from 'zod'
import {
  DAST_CREATED_VIA, DAST_MODES, DAST_TARGET_KINDS,
  type DastLaunchModule, type DastLaunchTarget, type DastModuleConstraints,
} from '#shared/dast'
import { getConfig } from '../utils/config'
import { compareVersions, readModulesState } from '../utils/catalog'
import type { Queryable } from '../utils/db'
import { mergeModules, readPrivateView } from '../catalog-private/view'
import { readBoundedText } from '../findings/fsread'
import { connectorEnabled } from '../ai/enqueue'
import { listDastTargets } from './targets'

const MAX_INDEX_BYTES = 8 * 1024 * 1024
const AI_NETWORKS = new Set(['target+ai-relay', 'browser+ai-relay'])
const STRICT: DastModuleConstraints = { llm_app: true, kinds: [], created_via: [], modes: [] }

const entrySchema = z.object({
  id: z.string().max(64),
  name: z.string().max(128).catch(''),
  version: z.string().max(64),
  categories: z.array(z.string().max(32)).max(16).catch([]),
  scan: z.object({ network: z.string().max(64).optional(), dast: z.unknown().optional() }).passthrough().nullable().catch(null).optional(),
}).passthrough()

const constraintsSchema = z.strictObject({
  llm_app: z.boolean(),
  kinds: z.array(z.enum(DAST_TARGET_KINDS)),
  created_via: z.array(z.enum(DAST_CREATED_VIA)),
  modes: z.array(z.enum(DAST_MODES)),
})

/** Contraintes d'un module relié au relais IA : bloc absent ou mal formé = le plus strict (aidast.constraints). */
export function moduleConstraints(network: string | undefined, raw: unknown): DastModuleConstraints | null {
  if (!AI_NETWORKS.has(network ?? '')) return null
  const r = constraintsSchema.safeParse(raw)
  if (!r.success) return STRICT
  return { llm_app: r.data.llm_app, kinds: [...new Set(r.data.kinds)], created_via: [...new Set(r.data.created_via)], modes: [...new Set(r.data.modes)] }
}

/** Modules DAST installés, actifs et sains, avec leurs contraintes lues dans l'index vérifié. */
export async function installedDastModules(cfg = getConfig()): Promise<DastLaunchModule[]> {
  const [state, text] = await Promise.all([
    readModulesState(cfg.modulesStateFile).catch(() => null),
    readBoundedText(cfg.catalogIndexFile, MAX_INDEX_BYTES).catch(() => null),
  ])
  const installed = (state?.modules ?? []).filter(m => m.type === 'scanner' && m.enabled && m.status === 'healthy')
  if (!installed.length || text === null) return []
  let doc: unknown
  try {
    doc = JSON.parse(text)
  }
  catch {
    return []
  }
  const official = Array.isArray((doc as { modules?: unknown } | null)?.modules) ? (doc as { modules: { id?: unknown }[] }).modules : []
  const entries = mergeModules(official, (await readPrivateView(cfg.catalogIndexFile)).modules).modules
    .map(raw => entrySchema.safeParse(raw)).filter(r => r.success).map(r => r.data!)
  const out: DastLaunchModule[] = []
  for (const m of installed) {
    const candidates = entries.filter(e => e.id === m.id)
    const e = candidates.find(c => c.version === m.version)
      ?? candidates.sort((a, b) => compareVersions(b.version, a.version))[0]
    if (!e || !e.categories.includes('dast')) continue
    const network = e.scan?.network
    out.push({ id: m.id, name: e.name || m.id, ai: AI_NETWORKS.has(network ?? ''), constraints: moduleConstraints(network, e.scan?.dast) })
  }
  return out.sort((a, b) => a.id.localeCompare(b.id))
}

export interface DastReadiness {
  /** Le profil choisi couvre la catégorie dast (release, dast…). */
  covers_dast: boolean
  ai_connector: boolean
  /** Projet « aucun envoi à l'IA » : une cible application LLM y est refusée. */
  project_no_send: boolean
  modules: DastLaunchModule[]
  targets: DastLaunchTarget[]
  /** Cible prise par défaut au lancement (la plus récente du projet, comme enqueueScan). */
  default_target_id: string | null
}

export async function dastReadiness(db: Queryable, projectId: string, profileSlug: string | null): Promise<DastReadiness> {
  const p = await db.query<{ dast: boolean }>(
    `SELECT ('dast' = ANY (pr.categories)) AS dast FROM profiles pr
      WHERE pr.id = COALESCE((SELECT id FROM profiles WHERE slug = $2), (SELECT profile_id FROM projects WHERE id = $1))`,
    [projectId, profileSlug])
  const covers = p.rows[0]?.dast === true
  const optOut = (await db.query<{ ai_opt_out: boolean }>('SELECT ai_opt_out FROM projects WHERE id = $1', [projectId])).rows[0]?.ai_opt_out !== false
  const [modules, ai, all] = await Promise.all([
    installedDastModules(),
    connectorEnabled().catch(() => false),
    listDastTargets(db, { projectId }),
  ])
  const now = Date.now()
  const targets: DastLaunchTarget[] = all
    .filter(t => t.state === 'active' && (!t.expires_at || Date.parse(t.expires_at) > now))
    .sort((a, b) => b.created_at.localeCompare(a.created_at) || a.id.localeCompare(b.id))
    .map(t => ({
      id: t.id, name: t.name, url: t.url, kind: t.kind, created_via: t.created_via, mode: t.mode, llm_app: t.llm_app,
      state: t.state, expires_at: t.expires_at,
      active_confirmed: t.mode === 'active' && !!t.active_confirmed_by && !!t.active_confirmed_at,
      resolved: t.addresses.length > 0,
    }))
  return { covers_dast: covers, ai_connector: ai, project_no_send: optOut, modules, targets, default_target_id: targets[0]?.id ?? null }
}
