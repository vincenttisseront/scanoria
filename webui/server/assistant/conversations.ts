// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) : conversations de l'assistant « Demander à Scanoria »
// (ai_conversations, ai_messages, migration 020). Visibles par leur auteur
// seulement, effacées après 30 jours par défaut (appliance_settings
// « assistant.retention_days »). Une question dépose une tâche IA
// (assistant-project ou assistant-global) dont le contexte est construit
// ici, avec les droits de la personne (contrat 47) ; la réponse, terminée et
// validée, devient un message dont chaque citation est revérifiée : une
// source absente, devenue invisible ou hors du projet de la conversation est
// retirée, ainsi que son repère dans le texte.
//
// Le service scanoria-ai ne lit ni n'écrit ces tables : il ne voit que le
// contexte joint à sa tâche, et n'écrit que dans ai_tasks.

import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { AI_PRIORITY, connectorEnabled, enqueueAiTask } from '../ai/enqueue'
import { UUID_RE } from '../ai/task-kit'
import { sanitizeText } from '../ai/sanitize'
import { redactText } from '../ai/redact'
import {
  ASSISTANT_GLOBAL_KIND, ASSISTANT_KINDS, ASSISTANT_PROJECT_KIND, AssistantOutput, boundAssistantInput, CONTEXT_TYPES,
  MAX_HISTORY, MAX_HISTORY_TEXT, MAX_QUESTION, type AssistantContextType, type Citation,
} from '../ai/tasks/assistant'
import { buildAssistantContext, type AssistantUser } from './context'
import { docIndex, findSection, type DocIndex } from './docs'

export const RETENTION_KEY = 'assistant.retention_days'
export const DEFAULT_RETENTION_DAYS = 30

const Question = z.string().trim().min(2).max(MAX_QUESTION)

export const NewConversationBody = z.strictObject({
  context_type: z.enum(CONTEXT_TYPES),
  context_id: z.string().regex(UUID_RE).nullable().optional(),
  question: Question,
  locale: z.enum(['fr', 'en']).optional(),
}).refine(b => (b.context_type === 'global' || b.context_type === 'docs') === !b.context_id, { path: ['context_id'] })
export type NewConversationBody = z.infer<typeof NewConversationBody>

export const QuestionBody = z.strictObject({ question: Question })

/** Questions en attente au plus par personne (le service IA traite une tâche à la fois). */
export const MAX_PENDING_PER_USER = 3

export class AssistantError extends Error {
  constructor(public readonly status: number, public readonly code: 'E_NOT_FOUND' | 'E_PRECONDITION' | 'E_UNAVAILABLE' | 'E_FORBIDDEN' | 'E_RATE_LIMITED', public readonly reason?: string) {
    super(code)
  }
}

interface ConversationRow { id: string, user_id: number, context_type: AssistantContextType, context_id: string | null, locale: 'fr' | 'en', created_at: Date, updated_at: Date }

export interface AssistantMessage {
  id: number
  role: 'user' | 'assistant'
  content: string
  citations: Citation[]
  created_at: string
  /** Réponse marquée IA : modèle et empreinte (§ 3.5, traçabilité). */
  ai: { task_id: string, model: string | null, model_digest: string | null } | null
  unsourced: boolean
}

export interface PendingState {
  message_id: number
  task_id: string | null
  status: 'queued' | 'running' | 'failed'
  error: string | null
}

async function conversationOf(db: Queryable, user: AssistantUser, id: string, lock = false): Promise<ConversationRow> {
  if (!UUID_RE.test(id)) throw new AssistantError(404, 'E_NOT_FOUND')
  const { rows } = await db.query<ConversationRow>(
    `SELECT id, user_id, context_type, context_id, locale, created_at, updated_at FROM ai_conversations
      WHERE id = $1 AND user_id = $2${lock ? ' FOR UPDATE' : ''}`, [id, user.id])
  if (!rows[0]) throw new AssistantError(404, 'E_NOT_FOUND')
  return rows[0]
}

async function withTransaction<T>(db: Queryable, fn: (c: Queryable) => Promise<T>): Promise<T> {
  const pool = db as Queryable & { connect?: () => Promise<Queryable & { release: () => void }>, release?: unknown }
  // Déjà une connexion (transaction en cours) : rien à ouvrir.
  if (!pool.connect || typeof pool.release === 'function') return fn(db)
  const c = await pool.connect()
  try {
    await c.query('BEGIN')
    const r = await fn(c)
    await c.query('COMMIT')
    return r
  }
  catch (err) {
    await c.query('ROLLBACK').catch(() => {})
    throw err
  }
  finally {
    c.release()
  }
}

/** Dernière question sans réponse : en attente, en cours ou en échec. */
async function pendingOf(db: Queryable, conversationId: string): Promise<PendingState | null> {
  const { rows } = await db.query<{ id: string, ai_task_id: string | null, status: string | null, error: string | null }>(
    `SELECT m.id, m.ai_task_id, t.status, t.error FROM ai_messages m LEFT JOIN ai_tasks t ON t.id = m.ai_task_id
      WHERE m.conversation_id = $1 AND m.role = 'user'
        AND NOT EXISTS (SELECT 1 FROM ai_messages a WHERE a.conversation_id = m.conversation_id AND a.role = 'assistant' AND a.id > m.id)
      ORDER BY m.id DESC LIMIT 1`, [conversationId])
  const r = rows[0]
  if (!r) return null
  // Terminée sans réponse enregistrée (sortie vide une fois les citations retirées) : à réessayer.
  if (r.status === 'done') {
    const a = await db.query('SELECT 1 FROM ai_messages WHERE conversation_id = $1 AND role = $2 AND ai_task_id = $3', [conversationId, 'assistant', r.ai_task_id])
    return a.rowCount ? null : { message_id: Number(r.id), task_id: r.ai_task_id, status: 'failed', error: 'invalid-output' }
  }
  const status = r.status === 'queued' || r.status === 'running' ? r.status : 'failed'
  return { message_id: Number(r.id), task_id: r.ai_task_id, status, error: status === 'failed' ? (r.error ?? 'unavailable') : null }
}

/** Projet de la conversation (cloisonnement des citations) ; null en mode global ou documentation. */
async function conversationProject(db: Queryable, c: ConversationRow): Promise<string | null> {
  if (!c.context_id) return null
  if (c.context_type === 'project') return c.context_id
  const table = c.context_type === 'scan' ? 'scans' : 'findings'
  const { rows } = await db.query<{ project_id: string }>(`SELECT project_id FROM ${table} WHERE id = $1`, [c.context_id])
  return rows[0]?.project_id ?? null
}

/**
 * Citations revérifiées au moment de l'enregistrement : l'objet existe, son
 * projet est actif et accepte l'IA, et il appartient au projet de la
 * conversation (sauf la documentation). Les autres sont retirées.
 */
export async function validateCitations(db: Queryable, c: ConversationRow, citations: Citation[], index: DocIndex = docIndex()): Promise<Citation[]> {
  const projectId = await conversationProject(db, c)
  const out: Citation[] = []
  for (const cit of citations) {
    if (cit.kind === 'doc') {
      const [file, anchor] = cit.ref.split('#')
      if (file && anchor && findSection(index, file, anchor)) out.push(cit)
      continue
    }
    if (cit.kind === 'overview') {
      if (!projectId && cit.ref === 'projects') out.push(cit)
      continue
    }
    if (!UUID_RE.test(cit.ref)) continue
    const sql = cit.kind === 'project'
      ? 'SELECT p.id AS project_id FROM projects p WHERE p.id = $1'
      : `SELECT o.project_id FROM ${cit.kind === 'scan' ? 'scans' : 'findings'} o WHERE o.id = $1`
    const { rows } = await db.query<{ project_id: string }>(
      `SELECT x.project_id FROM (${sql}) x JOIN projects p ON p.id = x.project_id WHERE p.archived_at IS NULL AND NOT p.ai_opt_out`, [cit.ref])
    const owner = rows[0]?.project_id
    if (owner && (!projectId || owner === projectId)) out.push(cit)
  }
  return out
}

/** Repères [n] des citations retirées ôtés du texte. */
function dropMarkers(text: string, kept: Set<number>): string {
  return text.replace(/\[(\d{1,2})\]/g, (m, n: string) => (kept.has(Number(n)) ? m : '')).replace(/[ \t]{2,}/g, ' ').trim()
}

/**
 * Réponses terminées enregistrées comme messages (une seule fois : la
 * conversation est verrouillée). Appelé à chaque lecture et par le flux, de
 * sorte qu'une réponse arrivée panneau fermé est retrouvée ensuite.
 */
export async function settleConversation(db: Queryable, user: AssistantUser, id: string): Promise<void> {
  await withTransaction(db, async (tx) => {
    const c = await conversationOf(tx, user, id, true)
    const { rows } = await tx.query<{ ai_task_id: string, output: unknown }>(
      `SELECT m.ai_task_id, t.output FROM ai_messages m JOIN ai_tasks t ON t.id = m.ai_task_id
        WHERE m.conversation_id = $1 AND m.role = 'user' AND t.status = 'done'
          AND NOT EXISTS (SELECT 1 FROM ai_messages a WHERE a.conversation_id = m.conversation_id AND a.role = 'assistant' AND a.ai_task_id = m.ai_task_id)
        ORDER BY m.id`, [id])
    for (const r of rows) {
      const parsed = AssistantOutput.safeParse(r.output)
      if (!parsed.success) continue
      const kept = await validateCitations(tx, c, parsed.data.citations)
      const content = sanitizeText(dropMarkers(parsed.data.answer, new Set(kept.map(k => k.n))), 16_000)
      if (!content) continue
      await tx.query(
        `INSERT INTO ai_messages (conversation_id, role, content, citations, ai_task_id) VALUES ($1, 'assistant', $2, $3, $4)`,
        [id, content, JSON.stringify(kept), r.ai_task_id])
      await tx.query('UPDATE ai_conversations SET updated_at = now() WHERE id = $1', [id])
    }
  })
}

/**
 * Historique envoyé avec une nouvelle question : les derniers échanges, bornés
 * (déjà masqués et échappés). Une conversation de projet est refusée en entier
 * si son projet n'accepte plus l'IA ; une conversation globale ou de
 * documentation ne renvoie que les questions, car une réponse passée peut
 * nommer un projet devenu « aucun envoi à l'IA » ou archivé.
 */
async function history(db: Queryable, c: ConversationRow): Promise<{ role: 'user' | 'assistant', content: string }[]> {
  const { rows } = await db.query<{ role: 'user' | 'assistant', content: string }>(
    `SELECT role, content FROM (SELECT id, role, content FROM ai_messages WHERE conversation_id = $1 AND (role = 'user' OR $3::boolean)
      ORDER BY id DESC LIMIT $2) h ORDER BY id`,
    [c.id, MAX_HISTORY, c.context_id !== null])
  return rows.map(r => ({ role: r.role, content: r.content.slice(0, MAX_HISTORY_TEXT) }))
}

/** Dépose la tâche qui répond à une question ; erreur si le contexte est refusé ou l'IA indisponible. */
async function enqueueAnswer(db: Queryable, user: AssistantUser, c: ConversationRow, question: string, priorHistory: { role: 'user' | 'assistant', content: string }[], today: Date): Promise<string> {
  const ctx = await buildAssistantContext(db, user, { contextType: c.context_type, contextId: c.context_id, question })
  if (!ctx.ok) {
    if (ctx.reason === 'not-found') throw new AssistantError(404, 'E_NOT_FOUND')
    if (ctx.reason === 'forbidden') throw new AssistantError(403, 'E_FORBIDDEN')
    throw new AssistantError(409, 'E_PRECONDITION', ctx.reason === 'opt-out' ? 'ai-opt-out' : 'archived')
  }
  const global = ctx.projectId === null
  const busy = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM ai_tasks WHERE requested_by = $1 AND kind = ANY($2::text[]) AND status IN ('queued', 'running')`,
    [user.id, ASSISTANT_KINDS])
  if ((busy.rows[0]?.n ?? 0) >= MAX_PENDING_PER_USER) throw new AssistantError(429, 'E_RATE_LIMITED', 'busy')
  const input = boundAssistantInput({
    question, context_type: c.context_type, today: today.toISOString().slice(0, 10), history: priorHistory,
    sources: ctx.sources, docs_mode: ctx.docsMode, doc_candidates: ctx.docCandidates,
  }, { global })
  if (!input) throw new AssistantError(409, 'E_PRECONDITION', 'context')
  const taskId = await enqueueAiTask(db, {
    kind: global ? ASSISTANT_GLOBAL_KIND : ASSISTANT_PROJECT_KIND,
    subjectType: 'conversation', subjectId: c.id, projectId: ctx.projectId,
    locale: c.locale, priority: AI_PRIORITY.interactive, requestedBy: user.id, context: input,
  })
  if (!taskId) throw new AssistantError(503, 'E_UNAVAILABLE')
  return taskId
}

async function requireConnector(): Promise<void> {
  if (!(await connectorEnabled())) throw new AssistantError(503, 'E_UNAVAILABLE')
}

/** Nouvelle conversation et sa première question. */
export async function startConversation(db: Queryable, user: AssistantUser & { locale: 'fr' | 'en' }, body: NewConversationBody, today = new Date()) {
  await requireConnector()
  return withTransaction(db, async (tx) => {
    const id = randomUUID()
    const { rows } = await tx.query<ConversationRow>(
      `INSERT INTO ai_conversations (id, user_id, context_type, context_id, locale) VALUES ($1, $2, $3, $4, $5)
       RETURNING id, user_id, context_type, context_id, locale, created_at, updated_at`,
      [id, user.id, body.context_type, body.context_id ?? null, body.locale ?? user.locale])
    const c = rows[0]!
    const taskId = await enqueueAnswer(tx, user, c, body.question, [], today)
    const m = await tx.query<{ id: string }>(
      `INSERT INTO ai_messages (conversation_id, role, content, ai_task_id) VALUES ($1, 'user', $2, $3) RETURNING id`,
      [id, redactText(body.question).text, taskId])
    return { conversation_id: id, message_id: Number(m.rows[0]!.id), task_id: taskId }
  })
}

/** Question suivante d'une conversation ; refusée tant que la précédente attend sa réponse. */
export async function askQuestion(db: Queryable, user: AssistantUser, id: string, question: string, today = new Date()) {
  await requireConnector()
  await settleConversation(db, user, id)
  return withTransaction(db, async (tx) => {
    const c = await conversationOf(tx, user, id, true)
    const pending = await pendingOf(tx, id)
    if (pending && pending.status !== 'failed') throw new AssistantError(409, 'E_PRECONDITION', 'pending')
    const taskId = await enqueueAnswer(tx, user, c, question, await history(tx, c), today)
    const m = await tx.query<{ id: string }>(
      `INSERT INTO ai_messages (conversation_id, role, content, ai_task_id) VALUES ($1, 'user', $2, $3) RETURNING id`,
      [id, redactText(question).text, taskId])
    await tx.query('UPDATE ai_conversations SET updated_at = now() WHERE id = $1', [id])
    return { conversation_id: id, message_id: Number(m.rows[0]!.id), task_id: taskId }
  })
}

/** Nouvel essai de la dernière question restée sans réponse (panne, délai, sortie invalide, annulation). */
export async function retryQuestion(db: Queryable, user: AssistantUser, id: string, today = new Date()) {
  await requireConnector()
  await settleConversation(db, user, id)
  return withTransaction(db, async (tx) => {
    const c = await conversationOf(tx, user, id, true)
    const pending = await pendingOf(tx, id)
    if (!pending || pending.status !== 'failed') throw new AssistantError(409, 'E_PRECONDITION', 'nothing-to-retry')
    const q = await tx.query<{ content: string }>('SELECT content FROM ai_messages WHERE id = $1', [pending.message_id])
    const prior = (await history(tx, c)).slice(0, -1)
    const taskId = await enqueueAnswer(tx, user, c, q.rows[0]!.content, prior, today)
    await tx.query('UPDATE ai_messages SET ai_task_id = $2 WHERE id = $1', [pending.message_id, taskId])
    return { conversation_id: id, message_id: pending.message_id, task_id: taskId }
  })
}

/** Annule la réponse en attente ou en cours ; le service arrête le flux au morceau suivant. */
export async function cancelQuestion(db: Queryable, user: AssistantUser, id: string): Promise<boolean> {
  await conversationOf(db, user, id)
  const pending = await pendingOf(db, id)
  if (!pending?.task_id || pending.status === 'failed') return false
  const r = await db.query(
    `UPDATE ai_tasks SET status = 'error', error = 'cancelled', finished_at = now()
      WHERE id = $1 AND status IN ('queued', 'running') AND kind = ANY($2::text[])`, [pending.task_id, ASSISTANT_KINDS])
  return (r.rowCount ?? 0) > 0
}

interface MessageRow { id: string, role: 'user' | 'assistant', content: string, citations: Citation[], created_at: Date, ai_task_id: string | null, model: string | null, model_digest: string | null }

function toMessage(r: MessageRow): AssistantMessage {
  return {
    id: Number(r.id),
    role: r.role,
    content: r.content,
    citations: Array.isArray(r.citations) ? r.citations : [],
    created_at: r.created_at.toISOString(),
    ai: r.role === 'assistant' && r.ai_task_id ? { task_id: r.ai_task_id, model: r.model, model_digest: r.model_digest } : null,
    unsourced: r.role === 'assistant' && (!Array.isArray(r.citations) || r.citations.length === 0),
  }
}

const MESSAGE_SQL = `SELECT m.id, m.role, m.content, m.citations, m.created_at, m.ai_task_id, t.model, t.model_digest
  FROM ai_messages m LEFT JOIN ai_tasks t ON t.id = m.ai_task_id`

/** Conversation complète (réponses terminées enregistrées d'abord) et état de la question en attente. */
export async function getConversation(db: Queryable, user: AssistantUser, id: string) {
  await settleConversation(db, user, id)
  const c = await conversationOf(db, user, id)
  const { rows } = await db.query<MessageRow>(`${MESSAGE_SQL} WHERE m.conversation_id = $1 ORDER BY m.id`, [id])
  const votes = await db.query<{ task_id: string, vote: 1 | -1 }>(
    `SELECT f.task_id, f.vote FROM ai_feedback f JOIN ai_messages m ON m.ai_task_id = f.task_id
      WHERE m.conversation_id = $1 AND m.role = 'assistant' AND f.user_id = $2`, [id, user.id])
  const vote = new Map(votes.rows.map(v => [v.task_id, v.vote]))
  return {
    id: c.id,
    context_type: c.context_type,
    context_id: c.context_id,
    locale: c.locale,
    created_at: c.created_at.toISOString(),
    updated_at: c.updated_at.toISOString(),
    messages: rows.map(r => ({ ...toMessage(r), vote: r.ai_task_id && r.role === 'assistant' ? (vote.get(r.ai_task_id) ?? null) : null })),
    pending: await pendingOf(db, id),
  }
}

/** Conversations de la personne, les plus récentes d'abord. */
export async function listConversations(db: Queryable, user: AssistantUser, limit = 30) {
  const { rows } = await db.query<{ id: string, context_type: string, context_id: string | null, updated_at: Date, title: string | null }>(
    `SELECT c.id, c.context_type, c.context_id, c.updated_at,
            (SELECT m.content FROM ai_messages m WHERE m.conversation_id = c.id AND m.role = 'user' ORDER BY m.id LIMIT 1) AS title
       FROM ai_conversations c WHERE c.user_id = $1 ORDER BY c.updated_at DESC, c.id LIMIT $2`, [user.id, limit])
  return rows.map(r => ({ id: r.id, context_type: r.context_type, context_id: r.context_id, updated_at: r.updated_at.toISOString(), title: (r.title ?? '').slice(0, 120) }))
}

/** État d'une question pour le flux : texte partiel échappé, réponse enregistrée, ou échec. */
export async function streamState(db: Queryable, user: AssistantUser, id: string, messageId: number): Promise<
  { state: 'queued' } | { state: 'running', partial: string } | { state: 'done', message: AssistantMessage } | { state: 'failed', error: string }
> {
  await conversationOf(db, user, id)
  const q = await db.query<{ ai_task_id: string | null, status: string | null, output: { partial?: unknown } | null, error: string | null }>(
    `SELECT m.ai_task_id, t.status, t.output, t.error FROM ai_messages m LEFT JOIN ai_tasks t ON t.id = m.ai_task_id
      WHERE m.id = $1 AND m.conversation_id = $2 AND m.role = 'user'`, [messageId, id])
  const r = q.rows[0]
  if (!r) throw new AssistantError(404, 'E_NOT_FOUND')
  if (r.status === 'queued') return { state: 'queued' }
  if (r.status === 'running') {
    const partial = typeof r.output?.partial === 'string' ? sanitizeText(r.output.partial, 8000) : ''
    return { state: 'running', partial }
  }
  if (r.status === 'done') {
    await settleConversation(db, user, id)
    const a = await db.query<MessageRow>(`${MESSAGE_SQL} WHERE m.conversation_id = $1 AND m.role = 'assistant' AND m.ai_task_id = $2`, [id, r.ai_task_id])
    if (a.rows[0]) return { state: 'done', message: toMessage(a.rows[0]) }
    return { state: 'failed', error: 'invalid-output' }
  }
  return { state: 'failed', error: r.error ?? 'unavailable' }
}

/** Efface une conversation de la personne ; le contexte de ses tâches IA est vidé (aucune question gardée). */
export async function deleteConversation(db: Queryable, user: AssistantUser, id: string): Promise<void> {
  await conversationOf(db, user, id)
  await withTransaction(db, async (tx) => {
    await forgetTasks(tx, [id])
    await tx.query('DELETE FROM ai_conversations WHERE id = $1 AND user_id = $2', [id, user.id])
  })
}

/** Les tâches gardent leur trace (journal des appels) mais plus la question, la réponse ni les retours. */
async function forgetTasks(db: Queryable, conversationIds: string[]): Promise<void> {
  if (!conversationIds.length) return
  // Votes et corrections (I24) effacés avec la conversation : ils citent la réponse.
  await db.query(
    `DELETE FROM ai_feedback WHERE task_id IN (SELECT id FROM ai_tasks
      WHERE subject_type = 'conversation' AND subject_id = ANY($1::text[]) AND kind = ANY($2::text[]))`, [conversationIds, ASSISTANT_KINDS])
  await db.query(
    `UPDATE ai_tasks SET context = NULL, output = CASE WHEN status = 'done' THEN '{"purged": true}'::jsonb ELSE NULL END
      WHERE subject_type = 'conversation' AND subject_id = ANY($1::text[]) AND kind = ANY($2::text[])
        AND status NOT IN ('queued', 'running')`, [conversationIds, ASSISTANT_KINDS])
  await db.query(
    `UPDATE ai_tasks SET status = 'error', error = 'cancelled', context = NULL, output = NULL, finished_at = now()
      WHERE subject_type = 'conversation' AND subject_id = ANY($1::text[]) AND kind = ANY($2::text[])
        AND status IN ('queued', 'running')`, [conversationIds, ASSISTANT_KINDS])
}

export async function retentionDays(db: Queryable): Promise<number> {
  const { rows } = await db.query<{ value: unknown }>('SELECT value FROM appliance_settings WHERE key = $1', [RETENTION_KEY])
  const v = rows[0]?.value
  return typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 365 ? v : DEFAULT_RETENTION_DAYS
}

/** Effacement des conversations inactives depuis la durée de rétention (30 jours par défaut). */
export async function purgeConversations(db: Queryable, now = new Date()): Promise<number> {
  const days = await retentionDays(db)
  const limit = new Date(now.getTime() - days * 86_400_000)
  return withTransaction(db, async (tx) => {
    const { rows } = await tx.query<{ id: string }>('DELETE FROM ai_conversations WHERE updated_at < $1 RETURNING id', [limit])
    await forgetTasks(tx, rows.map(r => r.id))
    return rows.length
  })
}
