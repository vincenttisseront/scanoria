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
import { AI_EMBED_QUEUE_MAX, AI_PRECOMPUTE_KIND_MAX, AI_PRECOMPUTE_QUEUE_MAX, AI_PRIORITY } from './enqueue'
import { EMBED_KINDS } from './tasks'

/** Délais d'expiration des tâches en file, en heures. */
export const AI_QUEUE_EXPIRY = {
  /** Banc d'essai nocturne (I23, G14) : remplacé la nuit suivante. */
  nightlyTestbedHours: 20,
  /** Demande interactive (explication à la demande, assistant, recherche…). */
  interactiveHours: 6,
  /** Précalcul (explications, résumés, embeddings…) : au-delà d'une semaine, il est fait à la demande. */
  precomputeHours: 7 * 24,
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
  /** Précalculs au-delà des plafonds de la file, écartés (« over-cap »). */
  trimmed: number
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

/**
 * Précalculs en file dont le résultat a été traité entre-temps (corrigé, faux
 * positif, accepté ; pré-tri d'un résultat déjà trié) : « skipped », motif
 * « subject-resolved ». scanoria-ai fait la même vérification au moment de
 * servir la tâche ; cet entretien garde le compte de la file honnête.
 */
export async function skipResolvedPrecomputes(db: Queryable): Promise<number> {
  const r = await db.query(
    `WITH q AS MATERIALIZED (
       SELECT id, kind, subject_id::uuid AS finding_id FROM ai_tasks
        WHERE status = 'queued' AND subject_type = 'finding' AND priority < $1
          AND subject_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
     UPDATE ai_tasks t SET status = 'skipped', error = 'subject-resolved', finished_at = now()
       FROM q JOIN findings f ON f.id = q.finding_id
      WHERE t.id = q.id AND t.status = 'queued'
        AND (f.status IN ('fixed', 'false-positive', 'accepted') OR (t.kind IN ('triage-finding', 'refute-finding', 'prove-finding') AND f.status <> 'new'))`,
    [AI_PRIORITY.interactive],
  )
  return r.rowCount ?? 0
}

/**
 * Précalculs par résultat ou par règle au-delà des plafonds de la file
 * (AI_PRECOMPUTE_KIND_MAX par type, AI_PRECOMPUTE_QUEUE_MAX en tout,
 * AI_EMBED_QUEUE_MAX pour les embeddings) : « skipped », motif « over-cap ».
 * enqueueAiTask ne dépose plus au-delà, mais une file remplie avant ces
 * plafonds (1.1.7 et avant : près de mille vérifications d'atteignabilité)
 * est ramenée sous eux dès le premier entretien après la mise à jour. Gardés
 * d'abord : la priorité, puis la gravité du résultat, puis les plus récents.
 * Un précalcul écarté reste disponible à la demande depuis la console.
 */
export async function trimPrecomputeBacklog(db: Queryable): Promise<number> {
  const uuid = `'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'`
  const r = await db.query(
    `WITH q AS MATERIALIZED (
       SELECT t.id, t.kind, t.priority, t.created_at, (t.kind = ANY($2::text[])) AS embed,
              CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END AS sev
         FROM ai_tasks t
         LEFT JOIN findings f ON t.subject_type = 'finding'
               AND f.id = CASE WHEN t.subject_id ~ ${uuid} THEN t.subject_id::uuid END
        WHERE t.status = 'queued' AND t.subject_type IN ('finding', 'rule') AND t.kind NOT IN ('probe', 'testbed')
          AND t.priority < $1),
     by_kind AS (
       SELECT q.*, row_number() OVER (PARTITION BY kind ORDER BY priority DESC, sev, created_at DESC, id) AS rk FROM q),
     overall AS (
       SELECT id, row_number() OVER (PARTITION BY embed ORDER BY priority DESC, sev, created_at DESC, id) AS rg, embed
         FROM by_kind WHERE embed OR rk <= $3::int),
     keep AS (
       SELECT id FROM overall WHERE rg <= CASE WHEN embed THEN $5::int ELSE $4::int END)
     UPDATE ai_tasks t SET status = 'skipped', error = 'over-cap', finished_at = now()
       FROM q WHERE t.id = q.id AND t.status = 'queued' AND NOT EXISTS (SELECT 1 FROM keep k WHERE k.id = q.id)`,
    [AI_PRIORITY.interactive, [...EMBED_KINDS], AI_PRECOMPUTE_KIND_MAX, AI_PRECOMPUTE_QUEUE_MAX, AI_EMBED_QUEUE_MAX],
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
           -- tests de connexion manuels : une semaine suffit au diagnostic
           OR (t.kind = 'connection-test' AND t.status = 'done' AND t.finished_at < now() - interval '7 days')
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
  const expired = await expireAiTasks(db) + await skipResolvedPrecomputes(db)
  // Après l'expiration : seuls les précalculs encore utiles comptent pour les plafonds.
  const trimmed = await trimPrecomputeBacklog(db)
  const purged = await purgeAiTasks(db)
  return { expired, trimmed, purged }
}

// ---- Vue d'ensemble de la file (bannière de la page Santé) ----

/** Classe d'une tâche, dans l'ordre où la file la sert. */
export type AiQueueClass = 'probe' | 'model-testbed' | 'interactive' | 'precompute' | 'nightly-testbed'
export const AI_QUEUE_CLASSES: readonly AiQueueClass[] = ['probe', 'model-testbed', 'interactive', 'precompute', 'nightly-testbed']

export function queueClass(kind: string, priority: number): AiQueueClass {
  if (kind === 'probe') return 'probe'
  if (kind === 'testbed') return priority >= SERVICE_PRIORITY ? 'model-testbed' : 'nightly-testbed'
  return priority >= AI_PRIORITY.interactive ? 'interactive' : 'precompute'
}

/** Durée retenue faute d'historique pour un type de tâche (s). */
export const AI_DEFAULT_TASK_SECONDS = 60
/** Tâches détaillées dans la bannière. */
const NEXT_SHOWN = 5

export interface AiQueueItem {
  kind: string
  /** Tâche visée par un banc d'essai (kind = testbed), sinon null. */
  subject: string | null
  class: AiQueueClass
  since: string
  /** Durée estimée de la tâche (s), d'après les tâches du même type déjà faites. */
  estimate_s: number
}

export interface AiQueueOverview {
  enabled: boolean
  /** open : serveur injoignable ; slow : il répond, mais après le délai des tâches. */
  circuit: AiServerState
  queued: number
  by_class: { class: AiQueueClass, n: number }[]
  running: (AiQueueItem & { elapsed_s: number }) | null
  next: AiQueueItem[]
  /** Temps estimé pour vider la file (s), tâche en cours comprise ; null si vide. */
  estimate_s: number | null
  /** Au moins une durée est une valeur par défaut (type jamais exécuté). */
  estimate_partial: boolean
  /** Expirations faites par l'entretien automatique ces dernières 24 h. */
  expired_24h: number
  /** Précalculs écartés ces dernières 24 h parce que la file dépassait ses plafonds. */
  trimmed_24h: number
}

const durationKey = (kind: string, subject: string | null) => (kind === 'testbed' && subject ? `testbed:${subject}` : kind)

/** État du serveur vu depuis le journal des appels : injoignable, lent ou normal. */
export type AiServerState = 'open' | 'slow' | 'closed'

/**
 * Disjoncteur vu depuis le journal des appels (le vrai vit dans scanoria-ai).
 * Un délai dépassé (« timeout ») est noté seulement quand le
 * serveur répond encore à /api/version : il est lent, pas injoignable, et
 * n'ouvre pas le disjoncteur. « error » est un serveur qui ne répond pas.
 * - open : le dernier appel a ouvert le disjoncteur, ou trois erreurs de suite ;
 * - slow : la série d'échecs en cours contient un délai dépassé ;
 * - closed : sinon.
 * Même règle pour la page Système › IA, la bannière de la file et /metrics.
 */
export function serverStateFromCalls(calls: { outcome: string, at?: Date }[], now = Date.now()): AiServerState {
  const end = calls.findIndex(c => c.outcome === 'ok' || c.outcome === 'invalid-output')
  const run = end === -1 ? calls : calls.slice(0, end)
  if (run[0]?.outcome === 'circuit-open') return 'open'
  if (run.filter(c => c.outcome === 'error').length >= 3) return 'open'
  // « Lent » se fonde sur un délai dépassé récent : sans appel depuis, l'état ne reste pas figé.
  if (run.some(c => c.outcome === 'timeout' && (!c.at || now - c.at.getTime() < SLOW_STATE_MS))) return 'slow'
  return 'closed'
}

/** Durée pendant laquelle un délai dépassé fait annoncer un serveur lent. */
export const SLOW_STATE_MS = 60 * 60_000

export function circuitOpenFromCalls(calls: { outcome: string }[]): boolean {
  return serverStateFromCalls(calls) === 'open'
}

/** Vue relue au plus toutes les 30 s, quel que soit le nombre d'onglets ouverts. */
const OVERVIEW_CACHE_MS = 30_000
let overviewCache: { at: number, enabled: boolean, value: AiQueueOverview } | undefined
export function clearAiQueueOverviewCache(): void {
  overviewCache = undefined
}

/** File IA expliquée : ce qui attend, dans quel ordre, combien de temps. */
export async function aiQueueOverview(db: Queryable, opts: { enabled: boolean, now?: number }): Promise<AiQueueOverview> {
  const now = opts.now ?? Date.now()
  if (overviewCache && overviewCache.enabled === opts.enabled && now - overviewCache.at < OVERVIEW_CACHE_MS) return overviewCache.value
  // Lectures bornées : comptage groupé et cinq premières dans l'ordre du service (index de file),
  // tâche en cours (concurrence 1), durées des seuls types présents dans la file.
  const [groups, head, running, calls, expired] = await Promise.all([
    db.query<{ kind: string, subject: string | null, priority: number, n: number }>(
      `SELECT kind, CASE WHEN kind = 'testbed' THEN subject_id END AS subject, priority, count(*)::int AS n
         FROM ai_tasks WHERE status = 'queued' GROUP BY 1, 2, 3`),
    db.query<{ kind: string, subject_id: string, priority: number, created_at: Date, started_at: Date | null }>(
      `SELECT kind, subject_id, priority, created_at, started_at FROM ai_tasks WHERE status = 'queued'
        ORDER BY priority DESC, created_at, id LIMIT $1`, [NEXT_SHOWN]),
    db.query<{ kind: string, subject_id: string, priority: number, created_at: Date, started_at: Date | null, elapsed_s: number | null }>(
      `SELECT kind, subject_id, priority, created_at, started_at, extract(epoch FROM now() - started_at)::float8 AS elapsed_s
         FROM ai_tasks WHERE status = 'running' ORDER BY started_at LIMIT 1`),
    db.query<{ outcome: string, at: Date }>(`SELECT outcome, at FROM ai_calls ORDER BY at DESC, id DESC LIMIT 20`),
    db.query<{ n: number, trimmed: number }>(
      `SELECT count(*) FILTER (WHERE error = 'expired')::int AS n, count(*) FILTER (WHERE error = 'over-cap')::int AS trimmed
         FROM ai_tasks WHERE status = 'skipped' AND error IN ('expired', 'over-cap') AND finished_at > now() - interval '24 hours'`),
  ])
  const keys = new Map<string, { kind: string, subject: string | null }>()
  for (const r of [...groups.rows.map(g => ({ kind: g.kind, subject: g.subject })), ...running.rows.map(r => ({ kind: r.kind, subject: r.kind === 'testbed' ? r.subject_id : null }))]) {
    keys.set(durationKey(r.kind, r.subject), r)
  }
  const avg = new Map<string, number>()
  if (keys.size) {
    const list = [...keys.values()]
    const durations = await db.query<{ kind: string, subject: string | null, avg_s: number | null }>(
      `SELECT k.kind, k.subject, d.avg_s
         FROM unnest($1::text[], $2::text[]) AS k(kind, subject)
         CROSS JOIN LATERAL (
           SELECT avg(extract(epoch FROM t.finished_at - t.started_at))::float8 AS avg_s FROM (
             SELECT started_at, finished_at FROM ai_tasks
              WHERE kind = k.kind AND (k.subject IS NULL OR subject_id = k.subject) AND status = 'done'
                AND started_at IS NOT NULL AND finished_at > started_at AND finished_at > now() - interval '30 days'
              ORDER BY finished_at DESC LIMIT 20) t) d`,
      [list.map(k => k.kind), list.map(k => k.subject)])
    for (const d of durations.rows) if (d.avg_s !== null) avg.set(durationKey(d.kind, d.subject), d.avg_s)
    // Durée réelle des appels au modèle (journal des appels), préférée à celle des tâches : une
    // tâche servie par le cache finit en un instant et ferait croire à un modèle rapide, et un
    // délai dépassé (noté avec sa durée) compte pour le temps qu'il a pris.
    const plain = list.filter(k => k.kind !== 'testbed').map(k => k.kind)
    if (plain.length) {
      const measured = await db.query<{ kind: string, avg_s: number | null }>(
        `SELECT k.kind, d.avg_s
           FROM unnest($1::text[]) AS k(kind)
           CROSS JOIN LATERAL (
             SELECT avg(c.duration_ms)::float8 / 1000 AS avg_s FROM (
               SELECT duration_ms FROM ai_calls
                WHERE kind = k.kind AND via = 'console' AND duration_ms IS NOT NULL
                  AND outcome IN ('ok', 'invalid-output', 'timeout') AND at > now() - interval '30 days'
                ORDER BY at DESC LIMIT 20) c) d`,
        [plain])
      for (const d of measured.rows) if (d.avg_s !== null) avg.set(d.kind, d.avg_s)
    }
  }
  let partial = false
  const estimate = (kind: string, subject: string | null) => {
    const v = avg.get(durationKey(kind, subject))
    if (v === undefined) partial = true
    return Math.max(1, Math.round(v ?? AI_DEFAULT_TASK_SECONDS))
  }
  const item = (r: { kind: string, subject_id: string, priority: number, created_at: Date, started_at: Date | null }): AiQueueItem => {
    const subject = r.kind === 'testbed' ? r.subject_id : null
    return {
      kind: r.kind, subject, class: queueClass(r.kind, r.priority),
      since: (r.started_at ?? r.created_at).toISOString(), estimate_s: estimate(r.kind, subject),
    }
  }
  const runRow = running.rows[0]
  const runningItem = runRow ? { ...item(runRow), elapsed_s: Math.max(0, Math.round(runRow.elapsed_s ?? 0)) } : null
  const counts = new Map<AiQueueClass, number>()
  let queued = 0
  let total = runningItem ? Math.max(0, runningItem.estimate_s - runningItem.elapsed_s) : 0
  for (const g of groups.rows) {
    const c = queueClass(g.kind, g.priority)
    counts.set(c, (counts.get(c) ?? 0) + g.n)
    queued += g.n
    total += g.n * estimate(g.kind, g.subject)
  }
  const circuit = opts.enabled ? serverStateFromCalls(calls.rows, now) : 'closed'
  const value: AiQueueOverview = {
    enabled: opts.enabled,
    circuit,
    queued,
    by_class: AI_QUEUE_CLASSES.filter(c => counts.has(c)).map(c => ({ class: c, n: counts.get(c)! })),
    running: runningItem,
    next: head.rows.map(item),
    // Serveur injoignable : aucune heure de fin ne peut être annoncée.
    estimate_s: circuit !== 'open' && (runningItem || queued) ? Math.round(total) : null,
    estimate_partial: partial,
    expired_24h: expired.rows[0]?.n ?? 0,
    trimmed_24h: expired.rows[0]?.trimmed ?? 0,
  }
  overviewCache = { at: now, enabled: opts.enabled, value }
  return value
}
