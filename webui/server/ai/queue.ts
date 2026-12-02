// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Entretien de la file IA (ai_tasks), par la console (rôle propriétaire de la
// table : scanoria-ai n'a pas le droit de supprimer).
//
// - Expiration : une tâche restée en file au-delà de son délai passe en
//   « skipped » (error = 'expired'), jamais supprimée sur le moment. Le banc
//   d'essai nocturne n'attend pas la nuit suivante, une demande interactive
//   n'attend pas indéfiniment une personne partie, un précalcul abandonné ne
//   bloque plus rien. La découverte des modèles et le banc d'essai d'un
//   nouveau modèle (priorité ≥ 80) sont gérés par scanoria-ai lui-même.
// - Purge : les lignes terminées sans valeur durable sont supprimées par lots
//   (erreurs et tâches écartées anciennes, bancs d'essai et découvertes
//   remplacés par un plus récent). Les sorties « done » des tâches ordinaires
//   servent de cache (I2, I5…) : elles ne sont jamais purgées ici. La dernière
//   ligne du banc d'essai de chaque tâche et de chaque modèle, et la dernière
//   découverte, restent toujours, sinon I23 serait rejoué.

import type { Queryable } from '../utils/db'
import { AI_PRIORITY } from './enqueue'
import { EMBED_KINDS } from './tasks'

/** Délais d'expiration des tâches en file, en heures. */
export const AI_QUEUE_EXPIRY = {
  /** Banc d'essai nocturne (I23, G14) : remplacé la nuit suivante. */
  nightlyTestbedHours: 20,
  /** Demande interactive (explication à la demande, assistant, recherche…). */
  interactiveHours: 6,
  /** Précalcul (explications, résumés, embeddings…). */
  precomputeHours: 30 * 24,
} as const

/** Conservation des lignes terminées, en jours. */
export const AI_QUEUE_RETENTION = {
  /** Tâches en erreur ou écartées. */
  failedDays: 30,
  /** Banc d'essai remplacé par un plus récent pour la même tâche et le même modèle. */
  supersededTestbedDays: 7,
  /** Découverte des modèles remplacée par une plus récente. */
  supersededProbeDays: 30,
} as const

/** Lignes supprimées au plus par passage (la purge reprend au passage suivant). */
export const AI_PURGE_BATCH = 2000

/** Priorité au-dessus de laquelle la tâche appartient au service (découverte, banc d'essai d'un nouveau modèle). */
const SERVICE_PRIORITY = 80

export interface AiQueueMaintenance {
  expired: number
  purged: number
}

/** Tâches en file au-delà de leur délai : « skipped », motif « expired ». */
export async function expireAiTasks(db: Queryable): Promise<number> {
  const r = await db.query(
    `UPDATE ai_tasks SET status = 'skipped', error = 'expired', finished_at = now()
      WHERE status = 'queued' AND priority < $1 AND (
            (kind = 'testbed' AND priority < $2 AND created_at < now() - make_interval(hours => $3))
         OR (kind NOT IN ('probe', 'testbed') AND priority >= $4 AND created_at < now() - make_interval(hours => $5))
         OR (kind NOT IN ('probe', 'testbed') AND priority < $4 AND created_at < now() - make_interval(hours => $6)
             -- embeddings remis en file par scanoria-ai après un changement de modèle (created_at inchangé)
             AND NOT (kind = ANY($7::text[]))))`,
    [SERVICE_PRIORITY, AI_PRIORITY.precompute, AI_QUEUE_EXPIRY.nightlyTestbedHours,
      AI_PRIORITY.interactive, AI_QUEUE_EXPIRY.interactiveHours, AI_QUEUE_EXPIRY.precomputeHours, [...EMBED_KINDS]],
  )
  return r.rowCount ?? 0
}

/** Lignes terminées sans valeur durable, supprimées par lot. */
export async function purgeAiTasks(db: Queryable, batch = AI_PURGE_BATCH): Promise<number> {
  const r = await db.query(
    `DELETE FROM ai_tasks WHERE id IN (
       SELECT t.id FROM ai_tasks t
        WHERE (t.status IN ('error', 'skipped') AND t.finished_at < now() - make_interval(days => $1)
               -- jamais la dernière ligne d'un banc d'essai (tâche, modèle) ni la dernière découverte
               AND (t.kind NOT IN ('testbed', 'probe') OR EXISTS (
                 SELECT 1 FROM ai_tasks n WHERE n.kind = t.kind AND n.subject_id = t.subject_id
                    AND n.model_digest IS NOT DISTINCT FROM t.model_digest AND n.status IN ('done', 'error')
                    AND n.finished_at > t.finished_at)))
           OR (t.kind = 'testbed' AND t.status = 'done' AND t.finished_at < now() - make_interval(days => $2)
               AND EXISTS (SELECT 1 FROM ai_tasks n WHERE n.kind = 'testbed' AND n.subject_id = t.subject_id
                              AND n.model_digest IS NOT DISTINCT FROM t.model_digest AND n.status IN ('done', 'error')
                              AND n.finished_at > t.finished_at))
           OR (t.kind = 'probe' AND t.status = 'done' AND t.finished_at < now() - make_interval(days => $3)
               AND EXISTS (SELECT 1 FROM ai_tasks n WHERE n.kind = 'probe' AND n.status = 'done' AND n.finished_at > t.finished_at))
        LIMIT $4)`,
    [AI_QUEUE_RETENTION.failedDays, AI_QUEUE_RETENTION.supersededTestbedDays, AI_QUEUE_RETENTION.supersededProbeDays, batch],
  )
  return r.rowCount ?? 0
}

/** Intervalle minimal entre deux entretiens (la passe de vigilance tourne chaque minute environ). */
export const AI_MAINTENANCE_EVERY_MS = 15 * 60_000
let lastMaintenance = 0

/** Expiration puis purge, au plus tous les quarts d'heure ; force pour les tests. */
export async function maintainAiQueue(db: Queryable, opts: { force?: boolean, now?: number } = {}): Promise<AiQueueMaintenance | null> {
  const now = opts.now ?? Date.now()
  if (!opts.force && now - lastMaintenance < AI_MAINTENANCE_EVERY_MS) return null
  lastMaintenance = now
  const expired = await expireAiTasks(db)
  const purged = await purgeAiTasks(db)
  return { expired, purged }
}
