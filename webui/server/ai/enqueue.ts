// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 7 de la 0.3 (chantiers-0.3/README.md) : point d'entrée unique des
// tâches IA, appelé par la file d'analyses (C), l'ingestion (D) et la console.
// Sans effet (null) si le connecteur est inactif, si la tâche est inconnue ou
// si le projet est marqué « aucun envoi à l'IA » ; ne lève jamais d'erreur :
// l'IA ne doit jamais faire échouer une analyse (§ 3.5).

import type { AiSubjectType } from '#shared/analysis'
import type { Queryable } from '../utils/db'
import { aiPaths, loadEndpoint } from './config'
import { CONTEXT_KINDS, CONTEXT_REQUIRED, contextDedupKey, sanitizeContext } from './context'
import { UUID_RE } from './task-kit'
import { TASKS } from './tasks'

export interface AiTaskRequest {
  kind: string
  subjectType: AiSubjectType
  subjectId: string
  projectId: string | null
  locale?: 'fr' | 'en'
  priority?: number
  requestedBy?: number | null
  /**
   * Contexte joint (I15 : { logs: [{ module, excerpt }] }, voir
   * server/ai/context.ts, aiLogContext). Revalidé, masqué et borné ici ;
   * ignoré pour une autre tâche ou s'il n'est pas conforme.
   */
  context?: unknown
}

/** Priorités : demande interactive avant précalcul (§ 3.5). */
export const AI_PRIORITY = { interactive: 50, precompute: 10 } as const

/**
 * Plafond des précalculs par résultat ou par règle en file. Au-delà, un nouveau précalcul n'est
 * pas déposé : il reste disponible à la demande (bouton de la console), et la
 * file ne s'allonge plus sans fin quand le serveur est lent. Le plafond compte
 * les précalculs de priorité égale ou supérieure : un précalcul urgent
 * (critical, high) entre tant que les urgents ne remplissent pas la file, même
 * si des précalculs moins urgents attendent. Les embeddings (I7), rapides et
 * de priorité la plus basse, ont leur propre plafond.
 */
export const AI_PRECOMPUTE_QUEUE_MAX = 150
/**
 * Plafond par type de précalcul (atteignabilité, explication, pré-tri…) : un
 * seul type ne remplit jamais toute la file. L'atteignabilité (I11), déposée
 * pour chaque vulnérabilité critical / high de chaque analyse, occupait à elle
 * seule près de mille places avant ce plafond.
 */
export const AI_PRECOMPUTE_KIND_MAX = 75
export const AI_EMBED_QUEUE_MAX = 2000

let endpointCache: { at: number, enabled: boolean } | undefined

export async function connectorEnabled(maxAgeMs = 10_000): Promise<boolean> {
  if (endpointCache && Date.now() - endpointCache.at < maxAgeMs) return endpointCache.enabled
  const ep = await loadEndpoint(aiPaths().endpointFile)
  endpointCache = { at: Date.now(), enabled: ep.enabled }
  return ep.enabled
}

export function clearConnectorCache(): void {
  endpointCache = undefined
}

/** Dépose une tâche IA ; renvoie son id, ou null si l'IA est inactive ou le projet exclu. */
export async function enqueueAiTask(db: Queryable, req: AiTaskRequest): Promise<string | null> {
  try {
    const def = TASKS[req.kind]
    if (!def || def.subjectType !== req.subjectType) return null
    if (!(def.subjectPattern ?? UUID_RE).test(req.subjectId)) return null
    const scoped = def.projectScoped !== false
    if (scoped ? !req.projectId : req.projectId) return null
    if (!(await connectorEnabled())) return null
    if (scoped) {
      const project = await db.query<{ ai_opt_out: boolean }>(
        'SELECT ai_opt_out FROM projects WHERE id = $1 AND archived_at IS NULL',
        [req.projectId],
      )
      if (project.rows.length !== 1 || project.rows[0]!.ai_opt_out) return null
    }
    let locale = req.locale
    if (!locale) {
      const s = await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = 'ui.default_locale'`)
      locale = s.rows[0]?.value === 'en' ? 'en' : 'fr'
    }
    // Les outils écrivent en anglais : rien à traduire pour un lecteur anglophone (I17).
    if (req.kind === 'translate-rule' && locale === 'en') return null
    const priority = Math.max(0, Math.min(100, Math.trunc(req.priority ?? AI_PRIORITY.precompute)))
    const given = sanitizeContext(req.kind, req.context)
    // Une demande identique en attente suffit ; un précalcul déjà fait avec le modèle retenu
    // (modèle d'embedding pour I7) n'est pas refait. Un nouveau contexte (I11 : index d'une
    // nouvelle analyse) donne une nouvelle tâche.
    const existing = await db.query<{ id: string, status: string, context: unknown }>(
      `SELECT id, status, context FROM ai_tasks
        WHERE kind = $1 AND subject_type = $2 AND subject_id = $3 AND locale = $4
          AND (status IN ('queued', 'running') OR ($5 AND status = 'done' AND model_digest IS NOT DISTINCT FROM (
                SELECT (CASE WHEN $6 THEN output->'selection'->'embedding' ELSE output->'selection'->'tasks'->$1 END)->>'digest'
                  FROM ai_tasks WHERE kind = 'probe' AND status = 'done' ORDER BY finished_at DESC LIMIT 1)))
        ORDER BY created_at DESC LIMIT 1`,
      [req.kind, req.subjectType, req.subjectId, locale, priority < AI_PRIORITY.interactive, !!def.embed],
    )
    const sameContext = (c: unknown) => !given || contextDedupKey(req.kind, c) === contextDedupKey(req.kind, given)
    const found = existing.rows.find(r => r.status !== 'done' || sameContext(r.context))
    if (found) {
      // Tâche encore en file avec un autre contexte (nouvelle analyse) : elle prend le plus récent.
      if (found.status === 'queued' && given && !sameContext(found.context)) {
        await db.query(`UPDATE ai_tasks SET context = $2 WHERE id = $1 AND status = 'queued'`, [found.id, JSON.stringify(given)])
      }
      if (found.status === 'queued' && priority >= AI_PRIORITY.interactive) {
        await db.query('UPDATE ai_tasks SET priority = GREATEST(priority, $2) WHERE id = $1', [found.id, priority])
      }
      return found.id
    }
    // Seuls les précalculs en nombre (par résultat, par règle) sont plafonnés : le résumé et le
    // verdict expliqué d'une analyse, les notes de release ou le rapport mensuel entrent toujours.
    if (priority < AI_PRIORITY.interactive && (req.subjectType === 'finding' || req.subjectType === 'rule')) {
      const embedKinds = Object.values(TASKS).filter(d => d.embed).map(d => d.kind)
      const full = await db.query<{ n: number }>(
        def.embed
          ? `SELECT count(*)::int AS n FROM ai_tasks WHERE status = 'queued' AND kind = ANY($1::text[])`
          : `SELECT count(*)::int AS n FROM ai_tasks WHERE status = 'queued' AND kind NOT IN ('probe', 'testbed')
               AND subject_type IN ('finding', 'rule') AND NOT (kind = ANY($1::text[])) AND priority >= $2 AND priority < $3`,
        def.embed ? [embedKinds] : [embedKinds, priority, AI_PRIORITY.interactive],
      )
      if ((full.rows[0]?.n ?? 0) >= (def.embed ? AI_EMBED_QUEUE_MAX : AI_PRECOMPUTE_QUEUE_MAX)) return null
      if (!def.embed) {
        const own = await db.query<{ n: number }>(
          `SELECT count(*)::int AS n FROM ai_tasks WHERE status = 'queued' AND kind = $1 AND priority >= $2 AND priority < $3`,
          [req.kind, priority, AI_PRIORITY.interactive],
        )
        if ((own.rows[0]?.n ?? 0) >= AI_PRECOMPUTE_KIND_MAX) return null
      }
    }
    let context = given
    if (!context && req.context === undefined && (CONTEXT_KINDS as readonly string[]).includes(req.kind)) {
      // Nouvelle demande (depuis la console) : le contexte joint par la file d'analyses est repris.
      const prev = await db.query<{ context: unknown }>(
        `SELECT context FROM ai_tasks WHERE kind = $1 AND subject_type = $2 AND subject_id = $3 AND context IS NOT NULL
          ORDER BY created_at DESC LIMIT 1`,
        [req.kind, req.subjectType, req.subjectId],
      )
      context = sanitizeContext(req.kind, prev.rows[0]?.context)
    }
    // I11 sans index (module reach-index absent, ou index purgé) : rien à évaluer.
    if (!context && (CONTEXT_REQUIRED as readonly string[]).includes(req.kind)) return null
    const { rows } = await db.query<{ id: string }>(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, locale, priority, requested_by, context)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
      [req.kind, scoped ? req.projectId : null, req.subjectType, req.subjectId, locale, priority, req.requestedBy ?? null,
        context ? JSON.stringify(context) : null],
    )
    return rows[0]?.id ?? null
  }
  catch (err) {
    console.error('[ai] enqueue failed:', (err as Error).message)
    return null
  }
}
