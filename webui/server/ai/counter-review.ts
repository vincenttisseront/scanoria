// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contre-expertise (1.6.12, Q8) : demande des deux lectures d'un résultat, puis
// conclusion calculée sans IA à partir de leurs réponses. Lecture seule : ni
// statut, ni gravité, ni verdict ne changent.

import { z } from 'zod'
import { COUNTER_CATEGORIES, COUNTER_CONCLUSIONS, COUNTER_KINDS, conclude, type CounterConclusion, type CounterReview, type CounterReviewList, type CounterReviewRow, type CounterSide } from '#shared/counter-review'
import type { Queryable } from '../utils/db'
import { EFFECTIVE_STATUS } from '../findings/triage'
import { currentDigest, requestExplanation } from './console'
import { connectorEnabled } from './enqueue'
import { myFeedback } from './feedback'
import { COUNTER_ANSWERS, COUNTER_PAIRS, type CounterOutput } from './tasks/counter-review'

type Locale = 'fr' | 'en'
const [REFUTED, PROVEN] = COUNTER_ANSWERS

export const CounterQuery = z.strictObject({ subject_id: z.uuid(), locale: z.enum(['fr', 'en']).optional() })
export const CounterListQuery = z.strictObject({
  project_id: z.uuid().optional(),
  conclusion: z.enum(COUNTER_CONCLUSIONS).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  offset: z.coerce.number().int().min(0).max(100_000).default(0),
})

async function eligible(db: Queryable, id: string): Promise<boolean | null> {
  const { rows } = await db.query<{ ok: boolean }>('SELECT snippet IS NOT NULL AND secret_type IS NULL AND category = ANY($2::text[]) AS ok FROM findings WHERE id = $1', [id, [...COUNTER_CATEGORIES]])
  return rows[0]?.ok ?? null
}

interface Pair {
  subject_id: string
  refute_id: string
  prove_id: string
  model: string | null
  model_digest: string | null
  prove_digest: string | null
  locale: string
  finished_at: Date
  refute: CounterOutput
  prove: CounterOutput
}

/**
 * Réponse à la forme de /api/ai/output : une seule « tâche » qui réunit les
 * deux lectures. Une demande en cours passe avant une réponse plus ancienne ;
 * une lecture seule ne conclut rien. null : résultat inconnu ou non concerné.
 */
export async function counterReview(db: Queryable, q: z.infer<typeof CounterQuery>, userLocale: Locale, userId: number) {
  const finding = (await db.query<{ ai_opt_out: boolean }>('SELECT p.ai_opt_out FROM findings f JOIN projects p ON p.id = f.project_id WHERE f.id = $1', [q.subject_id])).rows[0]
  if (!finding || !(await eligible(db, q.subject_id))) return null
  const state = { enabled: await connectorEnabled(), opt_out: finding.ai_opt_out }
  if (!state.enabled || state.opt_out) return { ...state, task: null }
  const last = (await db.query<{ id: string, status: string, error: string | null, locale: string }>(
    `SELECT DISTINCT ON (kind) id, status, error, locale FROM ai_tasks
      WHERE kind = ANY($1::text[]) AND subject_type = 'finding' AND subject_id = $2 ORDER BY kind, created_at DESC, id`, [[...COUNTER_KINDS], q.subject_id])).rows
  const locale = q.locale ?? userLocale
  const empty = { output: null, model: null, model_digest: null, generated_at: null, stale: false, feedback: null }
  const running = last.find(t => t.status === 'queued' || t.status === 'running')
  if (running) return { ...state, task: { ...empty, id: running.id, status: running.status, locale: running.locale, error: null } }
  const p = (await db.query<Pair>(COUNTER_PAIRS, [...COUNTER_ANSWERS, locale, q.subject_id])).rows[0]
  if (!p) {
    const failed = last.find(t => t.status === 'error' || t.status === 'skipped')
    return { ...state, task: failed ? { ...empty, id: failed.id, status: failed.status, locale: failed.locale, error: failed.error } : null }
  }
  const side = async (task_id: string, o: CounterOutput, decisive: string): Promise<CounterSide> => ({
    task_id, holds: o.answer === decisive, summary: o.summary, evidence: o.evidence, missing: o.missing, downgraded: !!o.downgraded, feedback: await myFeedback(db, task_id, userId),
  })
  const refute = await side(p.refute_id, p.refute, REFUTED)
  const prove = await side(p.prove_id, p.prove, PROVEN)
  const output: CounterReview = { ...conclude(refute.holds, prove.holds), refute, prove }
  const digests = await Promise.all(COUNTER_KINDS.map(kind => currentDigest(db, kind)))
  const stale = [p.model_digest, p.prove_digest].some((d, i) => digests[i] !== null && digests[i] !== d)
  return { ...state, task: { ...empty, id: p.refute_id, status: 'done', locale: p.locale, error: null, output, model: p.model, model_digest: p.model_digest, generated_at: p.finished_at.toISOString(), stale } }
}

export async function requestCounterReview(db: Queryable, q: z.infer<typeof CounterQuery>, userId: number, userLocale: Locale): Promise<{ found: boolean, task_ids: string[] }> {
  if (!(await eligible(db, q.subject_id))) return { found: false, task_ids: [] }
  const ids: string[] = []
  for (const kind of COUNTER_KINDS) {
    const r = await requestExplanation(db, { kind, subject_id: q.subject_id, locale: q.locale }, userId, userLocale)
    if (r.found && r.task_id) ids.push(r.task_id)
  }
  return { found: true, task_ids: ids }
}

const SEVERITY = `array_position(ARRAY['critical','high','medium','low','info'], f.severity)`

/** Résultats encore ouverts qui ont une contre-expertise, les désaccords d'abord. */
export async function listCounterReviews(db: Queryable, q: z.infer<typeof CounterListQuery>, locale: Locale): Promise<CounterReviewList> {
  const counts: Record<CounterConclusion, number> = { 'check': 0, 'likely-real': 0, 'likely-false-positive': 0 }
  if (!(await connectorEnabled())) return { enabled: false, counts, items: [], total: 0 }
  const from = `FROM (${COUNTER_PAIRS}) c JOIN findings f ON f.id = c.subject_id::uuid JOIN projects p ON p.id = f.project_id
    WHERE p.archived_at IS NULL AND NOT p.ai_opt_out AND ${EFFECTIVE_STATUS} = 'new' AND ($5::uuid IS NULL OR f.project_id = $5)`
  const base = [...COUNTER_ANSWERS, locale, null, q.project_id ?? null]
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.6.12
  for (const r of (await db.query<{ conclusion: CounterConclusion, n: number }>(`SELECT c.conclusion, count(*)::int AS n ${from} GROUP BY 1`, base)).rows) counts[r.conclusion] = r.n
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.6.12
  const { rows } = await db.query<Omit<CounterReviewRow, 'disagreement'>>(
    `SELECT f.id, p.name AS project_name, f.title, f.tool, f.rule_id, f.severity, f.path, f.start_line, c.conclusion, c.refuted, c.proven, c.refute->>'summary' AS refute, c.prove->>'summary' AS prove, c.model
       ${from} AND ($6::text IS NULL OR c.conclusion = $6)
      ORDER BY array_position(ARRAY['check','likely-real','likely-false-positive'], c.conclusion), ${SEVERITY}, c.finished_at DESC, f.id LIMIT $7 OFFSET $8`,
    [...base, q.conclusion ?? null, q.limit, q.offset])
  return {
    enabled: true, counts, total: q.conclusion ? counts[q.conclusion] : counts.check + counts['likely-real'] + counts['likely-false-positive'],
    items: rows.map(r => ({ ...r, disagreement: conclude(r.refuted, r.proven).disagreement })),
  }
}
