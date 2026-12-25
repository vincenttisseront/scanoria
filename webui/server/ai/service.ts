// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cœur du service scanoria-ai (CLAUDE.md § 3.5, I1) : file ai_tasks
// (interactif avant précalcul), concurrence 1, délai par tâche, relances,
// disjoncteur, cache par empreintes d'entrée et de modèle, découverte des
// modèles (tâche « probe ») et banc d'essai (tâche « testbed », I23).
// 0.5 : embeddings des résultats (I7, /api/embed) et résultats semblables du
// même projet, calculés ici sur un ensemble borné.
// Le service n'écrit que dans ai_tasks, ai_cache, ai_calls et ai_embeddings.

import { COUNTER_KINDS } from '#shared/counter-review'
import { createHash } from 'node:crypto'
import type { Queryable } from '../utils/db'
import type { ActiveEndpoint, AiEndpoint } from './config'
import { loadAiSettings } from './config'
import { GATE_PRIORITY_RELAY, OllamaGate } from './gate'
import { UUID_RE } from './task-kit'
import { contextFor, modelInfo, RELAY_KEY, selectModels, thinkOff, type ModelInfo, type Selection } from './models'
import { EMBED_MAX_INPUTS, OllamaError, type CallTimings, type ChatRequest, type ChatResult, type EmbedResult, type IdleTimeouts } from './ollama'
import { buildMessages, promptChars, type Locale } from './prompt'
import { COMPLETION_KINDS, EMBED_KINDS, PROMPT_VERSION, TASKS, TASK_KINDS, type TaskDefinition } from './tasks'
import { EMBED_SUITE, SUITES, scoreCase, summarize, type CaseResult } from './testbed'
import { chooseThreshold, cosine, MAX_NEIGHBOUR_POOL, nearest } from './tasks/similar'

/** Ce que le service attend d'un client Ollama (le vrai, ou un double en test). */
export interface OllamaLike {
  version: (timeoutMs?: number) => Promise<string>
  tags: (timeoutMs?: number) => Promise<{ name: string, digest: string, size: number }[]>
  show: (model: string, timeoutMs?: number) => Promise<Record<string, unknown>>
  chat: (req: ChatRequest, timeoutMs: number, idle?: IdleTimeouts) => Promise<ChatResult>
  /** Embeddings (I7) ; absent d'un double de test ancien : la tâche échoue proprement. */
  embed?: (model: string, input: string[], timeoutMs: number) => Promise<EmbedResult>
  /** Réponse en flux (I21) ; absente d'un double de test ancien : la tâche échoue proprement. */
  chatStream?: (req: ChatRequest, timeoutMs: number, onText: (visible: string) => boolean | Promise<boolean>, idleMs?: number, firstMs?: number) => Promise<ChatResult>
}

export interface ServiceDeps {
  /** Version du code en marche, rapportée par la découverte (service resté sur une ancienne version). */
  version?: string | null
  db: Queryable
  loadEndpoint: () => Promise<AiEndpoint>
  clientFor: (endpoint: ActiveEndpoint) => Promise<OllamaLike>
  now?: () => number
  log?: (msg: string) => void
  /** Attentes de la réponse lue en flux (tests) ; TASK_IDLE par défaut. */
  idle?: IdleTimeouts
  /** Guichet partagé avec le relais ; un guichet propre au service par défaut. */
  gate?: OllamaGate
}

/**
 * Réponse des tâches lue en flux : un serveur qui met longtemps à
 * commencer (modèle à charger, file d'attente du serveur, invite lue sans GPU,
 * passerelle placée devant Ollama) n'est plus abandonné au bout du délai de la
 * tâche. Le premier morceau est attendu jusqu'à 20 min, puis la génération ne
 * doit pas rester muette plus de 2 min ; le délai propre à la tâche borne la
 * génération elle-même (appel entier = premier morceau + délai de la tâche).
 * Indépendant du modèle : seul compte le signe de vie du serveur.
 */
export const TASK_IDLE: IdleTimeouts = { firstMs: 20 * 60_000, betweenMs: 120_000 }
/** Attente maximale d'un précalcul refusé au guichet avant d'y prendre son tour. */
export const GATE_PATIENCE_MS = 10 * 60_000
/** Vérification qu'un serveur en délai dépassé répond encore (/api/version). */
export const ALIVE_CHECK_MS = 5000

/**
 * Après un échec d'appel : le serveur répond-il encore ? Un délai dépassé
 * alors que /api/version répond est un serveur lent, pas injoignable : il
 * n'ouvre pas le disjoncteur (sinon la file entière s'arrête et la console
 * annonce à tort un serveur injoignable).
 */
export async function serverAlive(client: Pick<OllamaLike, 'version'>, err: unknown): Promise<boolean> {
  return (await serverCheck(client, err)).alive
}

/**
 * Comme serverAlive, avec le détail journalisé de l'échec (ai_calls.detail) :
 * étape atteinte par l'appel (connect, tls, request, first-chunk, stream) ou
 * code d'erreur, puis, quand /api/version a été essayé sans succès, son propre
 * détail après « version: ». Jamais de contenu, 200 caractères au plus.
 */
export async function serverCheck(client: Pick<OllamaLike, 'version'>, err: unknown): Promise<{ alive: boolean, detail: string | null }> {
  const main = failureDetail(err)
  if (!(err instanceof OllamaError) || err.kind !== 'timeout') return { alive: false, detail: main }
  try {
    await client.version(ALIVE_CHECK_MS)
    return { alive: true, detail: main }
  }
  catch (e) {
    return { alive: false, detail: `${main ?? 'timeout'} version:${failureDetail(e) ?? 'error'}`.slice(0, 200) }
  }
}

/** Détail court d'un échec d'appel : code d'erreur réseau, statut HTTP ou étape atteinte. */
export function failureDetail(err: unknown): string | null {
  if (!(err instanceof OllamaError)) return null
  if (err.kind === 'http') return err.status ? `http-${err.status}` : 'http'
  if (err.kind === 'protocol') return 'protocol'
  if (err.kind === 'cancelled') return 'cancelled'
  const parts = [err.phase ?? null, err.kind === 'network' ? (err.code ?? 'network') : null].filter(Boolean)
  return parts.length ? parts.join(':').slice(0, 200) : err.kind
}

/** La découverte des modèles passe avant tout (une requête à /api/tags) : sans elle, rien d'autre ne démarre,
 *  et une file de bancs d'essai lents (serveur de modèle qui ne répond plus) ne doit pas la retarder. */
export const PRIORITY = { probe: 90, testbed: 80, interactive: 50, precompute: 10 } as const
const MAX_ATTEMPTS = 4
/** Délai dépassé d'un serveur qui répond (lent) : une seule nouvelle tentative, l'attente étant déjà longue. */
const MAX_SLOW_ATTEMPTS = 2
const MAX_INVALID = 2
const PROBE_MAX_AGE_MS = 6 * 3600_000
/** Banc d'essai en erreur : la tâche reste désactivée ce temps-là, puis il est rejoué. */
const TESTBED_ERROR_HOLD_MS = 3600_000
/** Découverte en erreur : les tâches en attente échouent au lieu d'attendre sans fin. */
const PROBE_ERROR_HOLD_MS = 10 * 60_000
const MAX_MODELS = 30
/** Résultat qu'aucun précalcul n'aide plus (voir precomputeObsolete). */
export const RESOLVED_FINDING_STATUSES: readonly string[] = ['fixed', 'false-positive', 'accepted']
/** Embeddings recalculés après un changement de modèle d'embedding, par découverte. */
export const REEMBED_BATCH = 5000

/** Modèle retenu pour une tâche : modèle d'embedding pour I7, de rédaction sinon. */
export function choiceFor(selection: Selection, kind: string) {
  return TASKS[kind]?.embed ? selection.embedding : (selection.tasks[kind] ?? null)
}

// ---- Disjoncteur -------------------------------------------------------------

export class CircuitBreaker {
  private failures = 0
  private openUntil = 0
  private backoff: number

  constructor(private readonly threshold = 3, private readonly baseMs = 30_000, private readonly maxMs = 15 * 60_000) {
    this.backoff = baseMs
  }

  canCall(now: number): boolean {
    return now >= this.openUntil
  }

  /** Millisecondes avant la prochaine tentative (0 = fermé ou demi-ouvert). */
  retryIn(now: number): number {
    return Math.max(0, this.openUntil - now)
  }

  success(): void {
    this.failures = 0
    this.openUntil = 0
    this.backoff = this.baseMs
  }

  failure(now: number): boolean {
    this.failures += 1
    if (this.failures >= this.threshold) {
      this.openUntil = now + this.backoff
      this.backoff = Math.min(this.backoff * 2, this.maxMs)
      return true
    }
    return false
  }

  get state(): 'closed' | 'open' {
    return this.openUntil > 0 ? 'open' : 'closed'
  }
}

// ---- Empreintes ----------------------------------------------------------------

/** Ordre stable, indépendant de la locale (empreinte canonique). */
function byCodePoint(a: string, b: string): number {
  if (a === b) return 0
  return a < b ? -1 : 1
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`
  if (v && typeof v === 'object') {
    return `{${Object.keys(v as object).sort(byCodePoint).map(k => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}`
  }
  return JSON.stringify(v ?? null)
}

export function inputHash(kind: string, locale: string, input: unknown): string {
  return createHash('sha256').update(`${kind}|${locale}|v${PROMPT_VERSION}|${canonical(input)}`).digest('hex')
}

// ---- Tâches --------------------------------------------------------------------

export interface AiTaskRow {
  id: string
  kind: string
  project_id: string | null
  subject_type: string
  subject_id: string
  locale: Locale
  priority: number
  attempts: number
  context: unknown
}

export type TickResult = { state: 'idle' } | { state: 'worked', taskId: string } | { state: 'waiting', ms: number }

class InvalidOutput extends Error {}

export class AiService {
  readonly circuit = new CircuitBreaker()
  /** Guichet unique vers le serveur, partagé avec le relais des modules K (runtime.ts). */
  readonly gate: OllamaGate
  private gateRefusedSince: number | null = null
  /**
   * Pause des précalculs quand le serveur est lent (délais dépassés alors
   * qu'il répond) : un serveur vivant mais muet ne retient plus la file des
   * heures durant. Les demandes des personnes passent toujours.
   */
  readonly slowCircuit = new CircuitBreaker(2, 15 * 60_000, 60 * 60_000)
  private readonly now: () => number
  private readonly log: (msg: string) => void

  constructor(private readonly deps: ServiceDeps) {
    this.now = deps.now ?? Date.now
    this.log = deps.log ?? (() => {})
    this.gate = deps.gate ?? new OllamaGate()
  }

  /**
   * Test de connexion manuel réussi (connection-test.ts) : le serveur répond et
   * génère, les disjoncteurs se referment sans attendre leur prochain essai.
   */
  connectionRestored(): void {
    this.circuit.success()
    this.slowCircuit.success()
  }

  /** Au démarrage : une tâche « running » est celle d'un service interrompu. */
  async recover(): Promise<number> {
    const r = await this.deps.db.query(`UPDATE ai_tasks SET status = 'queued', started_at = NULL WHERE status = 'running'`)
    return r.rowCount ?? 0
  }

  private async claim(): Promise<AiTaskRow | null> {
    const { rows } = await this.deps.db.query<AiTaskRow>(
      `UPDATE ai_tasks SET status = 'running', started_at = now(), attempts = attempts + 1
        WHERE id = (SELECT id FROM ai_tasks WHERE status = 'queued' AND kind <> 'connection-test'
                     ORDER BY priority DESC, created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING id, kind, project_id, subject_type, subject_id, locale, priority, attempts, context`,
    )
    return rows[0] ?? null
  }

  private async finish(id: string, status: 'done' | 'error' | 'skipped', fields: { output?: unknown, error?: string, model?: string, digest?: string, hash?: string } = {}): Promise<void> {
    await this.deps.db.query(
      `UPDATE ai_tasks SET status = $2, output = $3, error = $4, model = COALESCE($5, model),
              model_digest = COALESCE($6, model_digest), input_hash = COALESCE($7, input_hash), finished_at = now()
        WHERE id = $1`,
      [id, status, fields.output === undefined ? null : JSON.stringify(fields.output), fields.error ?? null,
        fields.model ?? null, fields.digest ?? null, fields.hash ?? null],
    )
  }

  /** Remet une tâche en file sans compter la tentative (attente d'une sonde, du disjoncteur…). */
  private async requeue(id: string, countAttempt: boolean): Promise<void> {
    await this.deps.db.query(
      `UPDATE ai_tasks SET status = 'queued', started_at = NULL, attempts = attempts - $2 WHERE id = $1`,
      [id, countAttempt ? 0 : 1],
    )
  }

  /**
   * Appel au modèle en échec, journalisé avec sa durée. Délai dépassé mais
   * serveur qui répond : « timeout », disjoncteur inchangé (serveur lent).
   * Sinon « error », compté par le disjoncteur (serveur injoignable).
   */
  private async callFailed(task: AiTaskRow | null, kind: string, client: OllamaLike, model: string | null, err: unknown, started: number): Promise<void> {
    const elapsed = Math.max(0, Math.round(this.now() - started))
    const { alive, detail } = await serverCheck(client, err)
    await this.callLog(task, kind, model, 0, elapsed, alive ? 'timeout' : 'error', detail)
    if (alive) {
      this.log(`${kind}: no answer from ${model ?? 'the server'} after ${Math.round(elapsed / 1000)} s, server still answering: slow, circuit left closed`)
      if (this.slowCircuit.failure(this.now())) this.log('server slow: precomputes paused')
      return
    }
    if (this.circuit.failure(this.now())) await this.callLog(task, kind, model, 0, null, 'circuit-open')
  }

  private async callLog(task: AiTaskRow | null, kind: string, model: string | null, bytes: number, durationMs: number | null, outcome: string, detail: string | null = null, timings: CallTimings | null = null): Promise<void> {
    await this.deps.db.query(
      `INSERT INTO ai_calls (task_id, kind, project_id, model, bytes_sent, duration_ms, outcome, detail, timings)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [task?.id ?? null, kind, task?.project_id ?? null, model, bytes, durationMs, outcome, detail, timings ? JSON.stringify(timings) : null],
    )
  }

  /** Dépose une tâche du service si aucune identique n'attend déjà. */
  async enqueueInternal(kind: 'probe' | 'testbed', subjectId: string, priority: number): Promise<void> {
    // Un banc d'essai nocturne déjà en file, de priorité plus basse, est remplacé : sinon la
    // demande interactive qui l'attend repasserait sans fin devant lui (famine).
    await this.deps.db.query(
      `UPDATE ai_tasks SET status = 'skipped', error = 'superseded', finished_at = now()
        WHERE kind = $1 AND subject_type = 'testbed' AND subject_id = $2 AND status = 'queued' AND priority < $3`,
      [kind, subjectId, priority],
    )
    await this.deps.db.query(
      `INSERT INTO ai_tasks (kind, subject_type, subject_id, priority)
       SELECT $1, 'testbed', $2, $3
        WHERE NOT EXISTS (SELECT 1 FROM ai_tasks WHERE kind = $1 AND subject_type = 'testbed'
                            AND subject_id = $2 AND status IN ('queued', 'running'))`,
      [kind, subjectId, priority],
    )
  }

  /**
   * Banc d'essai nocturne (priorité sous le précalcul) et demande d'une
   * personne en attente : le banc d'essai rend la main entre deux cas et
   * repart en file, sans compter de tentative. Les demandes interactives
   * n'attendent ainsi jamais la fin d'une suite de cas lents.
   */
  private async yieldToPeople(task: AiTaskRow): Promise<boolean> {
    if (task.priority >= PRIORITY.precompute) return false
    const { rows } = await this.deps.db.query(
      `SELECT 1 FROM ai_tasks WHERE status = 'queued' AND priority >= $1 LIMIT 1`, [PRIORITY.interactive])
    if (!rows.length) return false
    await this.requeue(task.id, false)
    this.log(`nightly testbed ${task.subject_id} paused for an interactive request`)
    return true
  }

  /** Dernière découverte réussie des modèles. */
  async latestProbe(): Promise<{ selection: Selection, finishedAt: Date } | null> {
    const { rows } = await this.deps.db.query<{ output: { selection?: Selection }, finished_at: Date }>(
      `SELECT output, finished_at FROM ai_tasks WHERE kind = 'probe' AND status = 'done'
        ORDER BY finished_at DESC LIMIT 1`,
    )
    const row = rows[0]
    return row?.output?.selection ? { selection: row.output.selection, finishedAt: row.finished_at } : null
  }

  /**
   * Résultat du banc d'essai d'une tâche pour un modèle précis, ou null s'il
   * n'a pas tourné. Un banc d'essai en erreur (serveur injoignable, sorties
   * invalides répétées) compte comme échoué pendant une heure, puis il est
   * rejoué : aucune tâche n'attend indéfiniment.
   */
  async testbedPassed(kind: string, digest: string): Promise<boolean | null> {
    const { rows } = await this.deps.db.query<{ status: string, output: { passed?: boolean } | null, finished_at: Date | null }>(
      `SELECT status, output, finished_at FROM ai_tasks
        WHERE kind = 'testbed' AND subject_id = $1 AND status IN ('done', 'error') AND model_digest = $2
        ORDER BY finished_at DESC NULLS LAST LIMIT 1`,
      [kind, digest],
    )
    const row = rows[0]
    if (!row) return null
    if (row.status === 'error') return row.finished_at && this.now() - row.finished_at.getTime() < TESTBED_ERROR_HOLD_MS ? false : null
    return typeof row.output?.passed === 'boolean' ? row.output.passed : null
  }

  /** Erreur de la dernière découverte si elle est récente et qu'aucune n'a abouti depuis. */
  private async recentProbeError(): Promise<string | null> {
    const { rows } = await this.deps.db.query<{ status: string, error: string | null, finished_at: Date | null }>(
      `SELECT status, error, finished_at FROM ai_tasks WHERE kind = 'probe' AND status IN ('done', 'error')
        ORDER BY finished_at DESC NULLS LAST LIMIT 1`,
    )
    const row = rows[0]
    if (!row || row.status !== 'error' || !row.finished_at) return null
    return this.now() - row.finished_at.getTime() < PROBE_ERROR_HOLD_MS ? (row.error ?? 'network') : null
  }

  /** Lance une découverte si la dernière a plus de six heures (ou n'existe pas). */
  async ensureFreshProbe(): Promise<void> {
    const p = await this.latestProbe()
    if (!p || this.now() - p.finishedAt.getTime() > PROBE_MAX_AGE_MS) await this.enqueueInternal('probe', 'connector', PRIORITY.probe)
  }

  /**
   * Une tâche de la file, servie au guichet unique partagé avec le relais
   * (gate.ts) : un seul appel à la fois vers le serveur. Une tâche plus urgente
   * que le relais (sonde, banc d'essai, demande d'une personne) attend son tour
   * au guichet ; un précalcul repasse plus tard, sans retenir la file.
   */
  async tick(): Promise<TickResult> {
    const { rows } = await this.deps.db.query<{ top: number | null }>(
      `SELECT max(priority)::int AS top FROM ai_tasks WHERE status = 'queued'`)
    const top = rows[0]?.top ?? null
    if (top === null) return { state: 'idle' }
    if (this.gate.tryAcquire(top)) this.gateRefusedSince = null
    else {
      // Précalcul refusé au guichet depuis GATE_PATIENCE_MS (lot long de modules) :
      // il prend sa place dans la file du relais, à son rang d'arrivée (aucune famine, G17).
      this.gateRefusedSince ??= this.now()
      if (top <= GATE_PRIORITY_RELAY && this.now() - this.gateRefusedSince < GATE_PATIENCE_MS) return { state: 'waiting', ms: 1000 }
      await this.gate.acquire(Math.max(top, GATE_PRIORITY_RELAY), 'queue')
      this.gateRefusedSince = null
    }
    try {
      return await this.tickLocked()
    }
    finally {
      this.gate.release()
    }
  }

  private async tickLocked(): Promise<TickResult> {
    const task = await this.claim()
    if (!task) return { state: 'idle' }
    try {
      const endpoint = await this.deps.loadEndpoint()
      if (!endpoint.enabled) {
        await this.finish(task.id, 'skipped', { error: 'connector-disabled' })
        return { state: 'worked', taskId: task.id }
      }
      if (!this.circuit.canCall(this.now())) {
        await this.requeue(task.id, false)
        return { state: 'waiting', ms: this.circuit.retryIn(this.now()) }
      }
      if (task.priority < PRIORITY.interactive && !this.slowCircuit.canCall(this.now())) {
        // Serveur lent : précalculs et bancs d'essai nocturnes en pause ; une demande d'une
        // personne déposée entre-temps passe devant (elle est servie au tick suivant).
        await this.requeue(task.id, false)
        const person = await this.deps.db.query(`SELECT 1 FROM ai_tasks WHERE status = 'queued' AND priority >= $1 LIMIT 1`, [PRIORITY.interactive])
        return { state: 'waiting', ms: person.rows.length ? 0 : Math.min(10_000, this.slowCircuit.retryIn(this.now())) }
      }
      const client = await this.deps.clientFor(endpoint)
      if (task.kind === 'probe') return await this.runProbe(task, client)
      if (task.kind === 'testbed') return await this.runTestbed(task, client)
      const def = TASKS[task.kind]
      if (!def || def.subjectType !== task.subject_type) {
        await this.finish(task.id, 'skipped', { error: 'unknown-kind' })
        return { state: 'worked', taskId: task.id }
      }
      return await this.runTask(task, def, client)
    }
    catch (err) {
      this.log(`task ${task.id} (${task.kind}) failed: ${(err as Error).message}`)
      await this.finish(task.id, 'error', { error: 'internal' }).catch(() => {})
      return { state: 'worked', taskId: task.id }
    }
  }

  private async projectAllows(projectId: string | null): Promise<boolean> {
    if (!projectId) return false
    const { rows } = await this.deps.db.query<{ ai_opt_out: boolean, archived_at: Date | null }>(
      'SELECT ai_opt_out, archived_at FROM projects WHERE id = $1',
      [projectId],
    )
    return rows.length === 1 && !rows[0]!.ai_opt_out && rows[0]!.archived_at === null
  }

  /**
   * Précalcul devenu inutile pendant son attente : résultat corrigé,
   * faux positif ou accepté, ou pré-tri d'un résultat déjà trié par une
   * personne. Une demande interactive est toujours servie.
   */
  private async precomputeObsolete(task: AiTaskRow, def: TaskDefinition): Promise<boolean> {
    if (task.priority >= PRIORITY.interactive || def.subjectType !== 'finding' || !UUID_RE.test(task.subject_id)) return false
    const { rows } = await this.deps.db.query<{ status: string }>('SELECT status FROM findings WHERE id = $1', [task.subject_id])
    const status = rows[0]?.status
    if (!status) return false
    return RESOLVED_FINDING_STATUSES.includes(status) || (['triage-finding', ...COUNTER_KINDS].includes(def.kind) && status !== 'new')
  }

  /** Appel du modèle, validation zod, échappement ; journalise chaque appel. */
  private async generate<I, O>(task: AiTaskRow | null, def: TaskDefinition<I, O>, client: OllamaLike, model: { model: string, context: number | null, thinking?: boolean }, locale: Locale, input: I): Promise<O> {
    const messages = buildMessages(locale, def.instruction(locale), input)
    const numCtx = contextFor(promptChars(messages), model.context)
    let result: ChatResult
    const idle = this.deps.idle ?? TASK_IDLE
    const started = this.now()
    try {
      result = await client.chat({ model: model.model, messages, format: def.jsonSchema, numCtx, ...thinkOff(model) }, idle.firstMs + def.timeoutMs, idle)
    }
    catch (err) {
      await this.callFailed(task, def.kind, client, model.model, err, started)
      throw err
    }
    this.circuit.success()
    this.slowCircuit.success()
    let parsed: unknown
    try {
      parsed = JSON.parse(result.content)
    }
    catch {
      parsed = undefined
    }
    const valid = def.output.safeParse(parsed)
    await this.callLog(task, def.kind, model.model, result.bytesSent, result.durationMs, valid.success ? 'ok' : 'invalid-output', null, result.timings ?? null)
    if (!valid.success) throw new InvalidOutput('invalid output')
    const out = def.finalize(valid.data, input)
    if (def.accept && !def.accept(out, input)) throw new InvalidOutput('rejected output')
    return out
  }

  private async runTask(task: AiTaskRow, def: TaskDefinition, client: OllamaLike): Promise<TickResult> {
    // Tâche transverse (I17) : sans projet ; sa lecture écarte d'elle-même les projets exclus.
    const scoped = def.projectScoped !== false
    if (scoped ? !(await this.projectAllows(task.project_id)) : task.project_id !== null) {
      await this.finish(task.id, 'skipped', { error: 'opt-out' })
      return { state: 'worked', taskId: task.id }
    }
    const probe = await this.latestProbe()
    if (!probe) {
      const probeError = await this.recentProbeError()
      if (probeError) {
        await this.finish(task.id, 'error', { error: probeError })
        return { state: 'worked', taskId: task.id }
      }
      await this.enqueueInternal('probe', 'connector', PRIORITY.probe)
      await this.requeue(task.id, false)
      return { state: 'waiting', ms: 0 }
    }
    const choice = choiceFor(probe.selection, def.kind)
    if (!choice) {
      // I7 sans modèle d'embedding : masquée et signalée, jamais remplacée par autre chose.
      await this.finish(task.id, def.embed ? 'skipped' : 'error', { error: def.embed ? 'no-embedding-model' : 'no-model' })
      return { state: 'worked', taskId: task.id }
    }
    const tb = await this.testbedPassed(def.kind, choice.digest)
    if (tb === null) {
      await this.enqueueInternal('testbed', def.kind, PRIORITY.testbed)
      await this.requeue(task.id, false)
      return { state: 'waiting', ms: 0 }
    }
    if (!tb) {
      await this.finish(task.id, 'skipped', { error: 'disabled-by-testbed', model: choice.model, digest: choice.digest })
      return { state: 'worked', taskId: task.id }
    }
    if (await this.precomputeObsolete(task, def)) {
      await this.finish(task.id, 'skipped', { error: 'subject-resolved' })
      return { state: 'worked', taskId: task.id }
    }
    const input = await def.load(this.deps.db, { projectId: task.project_id, subjectId: task.subject_id, context: task.context })
    if (input === null) {
      await this.finish(task.id, 'skipped', { error: 'subject-missing' })
      return { state: 'worked', taskId: task.id }
    }
    if (def.embed) return await this.runEmbed(task, def, client, choice, def.embed(input))
    if (def.stream) return await this.runStream(task, def, client, choice, input)
    const hash = inputHash(def.kind, task.locale, input)
    const cached = await this.deps.db.query<{ output: unknown }>(
      'SELECT output FROM ai_cache WHERE kind = $1 AND input_hash = $2 AND model_digest = $3 AND locale = $4',
      [def.kind, hash, choice.digest, task.locale],
    )
    if (cached.rows[0]) {
      await this.finish(task.id, 'done', { output: cached.rows[0].output, model: choice.model, digest: choice.digest, hash })
      return { state: 'worked', taskId: task.id }
    }
    try {
      const output = await this.generate(task, def, client, choice, task.locale, input)
      await this.deps.db.query(
        `INSERT INTO ai_cache (kind, input_hash, model_digest, locale, output) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING`,
        [def.kind, hash, choice.digest, task.locale, JSON.stringify(output)],
      )
      await this.finish(task.id, 'done', { output, model: choice.model, digest: choice.digest, hash })
      return { state: 'worked', taskId: task.id }
    }
    catch (err) {
      return await this.failed(task, err, choice, hash)
    }
  }

  /**
   * I21 (0.9) : réponse en flux, sans cache (chaque question est unique). Le
   * texte visible est publié dans ai_tasks.output ({ partial }) au plus toutes
   * les 250 ms ; une tâche que la console a annulée (statut changé) arrête
   * l'appel. La sortie finale remplace le texte partiel, validée par zod.
   */
  private async runStream(task: AiTaskRow, def: TaskDefinition, client: OllamaLike, choice: { model: string, digest: string, context: number | null }, input: unknown): Promise<TickResult> {
    let output: unknown
    try {
      const placed = def.stream!.docs ? await this.placeDocs(task, def, client, input) : input
      output = await this.generateStream(task, def, client, choice, task.locale, placed, true)
    }
    catch (err) {
      if (err instanceof OllamaError && err.kind === 'cancelled') return { state: 'worked', taskId: task.id }
      return await this.failed(task, err, choice)
    }
    // Annulée par la console pendant le dernier morceau : la réponse n'est pas gardée.
    // Une seule requête : une annulation arrivée entre une lecture et l'écriture ne peut pas être écrasée.
    await this.deps.db.query(
      `UPDATE ai_tasks SET status = 'done', output = $2, error = NULL, model = $3, model_digest = $4, finished_at = now()
        WHERE id = $1 AND status = 'running'`, [task.id, JSON.stringify(output), choice.model, choice.digest])
    return { state: 'worked', taskId: task.id }
  }

  /**
   * Classement des sources de documentation (I21) : embeddings de la question
   * et des candidates (vecteurs des candidates gardés dans ai_cache, clé
   * « embed-doc »), si le modèle d'embedding a passé son banc d'essai ; sinon,
   * ou en cas d'échec, l'ordre lexical de la console est gardé.
   */
  private async placeDocs(task: AiTaskRow, def: TaskDefinition, client: OllamaLike, input: unknown): Promise<unknown> {
    const docs = def.stream!.docs!
    const texts = docs.candidates(input)
    if (!texts.length) return docs.place(input, null, 'lexical')
    const emb = (await this.latestProbe())?.selection.embedding
    if (!emb || (await this.testbedPassed('embed-finding', emb.digest)) !== true) return docs.place(input, null, 'lexical')
    try {
      const vectors: (number[] | null)[] = []
      for (const t of texts) {
        const c = await this.deps.db.query<{ output: number[] }>(
          `SELECT output FROM ai_cache WHERE kind = 'embed-doc' AND input_hash = $1 AND model_digest = $2 AND locale = 'any'`,
          [inputHash('embed-doc', 'any', t), emb.digest],
        )
        vectors.push(Array.isArray(c.rows[0]?.output) ? c.rows[0]!.output : null)
      }
      const missing = texts.map((t, i) => (vectors[i] ? null : t)).filter((t): t is string => t !== null)
      const all = [docs.query(input), ...missing]
      const fresh: number[][] = []
      for (let i = 0; i < all.length; i += EMBED_MAX_INPUTS) fresh.push(...await this.embedCall(task, def.kind, client, emb.model, all.slice(i, i + EMBED_MAX_INPUTS), 60_000))
      const q = fresh[0]!
      let k = 1
      for (let i = 0; i < vectors.length; i++) {
        if (vectors[i]) continue
        vectors[i] = fresh[k++]!
        await this.deps.db.query(
          `INSERT INTO ai_cache (kind, input_hash, model_digest, locale, output) VALUES ('embed-doc', $1, $2, 'any', $3) ON CONFLICT DO NOTHING`,
          [inputHash('embed-doc', 'any', texts[i]!), emb.digest, JSON.stringify(vectors[i])],
        )
      }
      const order = vectors.map((v, i) => ({ i, score: v && v.length === q.length ? cosine(q, v) : -1 }))
        .sort((a, b) => b.score - a.score || a.i - b.i).map(o => o.i)
      return docs.place(input, order, 'embedding')
    }
    catch (err) {
      this.log(`doc ranking fell back to lexical: ${(err as Error).message}`)
      return docs.place(input, null, 'lexical')
    }
  }

  /** Appel en flux journalisé, sous le disjoncteur ; publish : texte partiel écrit dans la tâche. */
  private async generateStream(task: AiTaskRow, def: TaskDefinition, client: OllamaLike, model: { model: string, context: number | null, thinking?: boolean }, locale: Locale, input: unknown, publish: boolean): Promise<unknown> {
    const spec = def.stream!
    if (!client.chatStream) throw new OllamaError('protocol', 'stream not supported')
    const messages = spec.messages(locale, input)
    const numCtx = contextFor(promptChars(messages), model.context)
    let last = 0
    let lastText = ''
    const onText = async (visible: string): Promise<boolean> => {
      if (visible.length > spec.maxChars) return true
      if (!publish || visible === lastText || this.now() - last < 250) return true
      last = this.now()
      lastText = visible
      const r = await this.deps.db.query(
        `UPDATE ai_tasks SET output = jsonb_build_object('partial', $2::text) WHERE id = $1 AND status = 'running'`,
        [task.id, visible],
      )
      return (r.rowCount ?? 0) > 0
    }
    if (publish) await this.deps.db.query(`UPDATE ai_tasks SET output = NULL WHERE id = $1 AND status = 'running'`, [task.id])
    let result: ChatResult
    const started = this.now()
    try {
      const idle = this.deps.idle ?? TASK_IDLE
      result = await client.chatStream({ model: model.model, messages, format: null, numCtx, maxTokens: Math.ceil(spec.maxChars / 2), ...thinkOff(model) }, idle.firstMs + def.timeoutMs, onText, idle.betweenMs, idle.firstMs)
    }
    catch (err) {
      const cancelled = err instanceof OllamaError && err.kind === 'cancelled'
      // Annulation : journalisée comme « error » (seules valeurs permises de ai_calls.outcome), jamais comptée comme une panne.
      if (cancelled) await this.callLog(task, def.kind, model.model, 0, null, 'error')
      else await this.callFailed(task, def.kind, client, model.model, err, started)
      throw err
    }
    this.circuit.success()
    this.slowCircuit.success()
    const out = spec.finalize(result.content, input)
    const valid = out === null ? null : def.output.safeParse(out)
    await this.callLog(task, def.kind, model.model, result.bytesSent, result.durationMs, valid?.success ? 'ok' : 'invalid-output', null, result.timings ?? null)
    if (!valid?.success) throw new InvalidOutput('invalid output')
    return valid.data
  }

  private async failed(task: AiTaskRow, err: unknown, choice: { model: string, digest: string }, hash?: string): Promise<TickResult> {
    const invalid = err instanceof InvalidOutput
    const slow = err instanceof OllamaError && err.kind === 'timeout'
    const limit = invalid ? MAX_INVALID : slow ? MAX_SLOW_ATTEMPTS : MAX_ATTEMPTS
    if (task.attempts < limit) {
      await this.requeue(task.id, true)
      return { state: 'waiting', ms: invalid ? 0 : this.circuit.retryIn(this.now()) || Math.min(60_000, 2 ** task.attempts * 1000) }
    }
    await this.finish(task.id, 'error', {
      error: invalid ? 'invalid-output' : err instanceof OllamaError ? err.kind : 'internal',
      model: choice.model, digest: choice.digest, hash,
    })
    return { state: 'worked', taskId: task.id }
  }

  /** Un appel /api/embed journalisé, sous le disjoncteur. */
  private async embedCall(task: AiTaskRow | null, kind: string, client: OllamaLike, model: string, input: string[], timeoutMs: number): Promise<number[][]> {
    if (!client.embed) throw new OllamaError('protocol', 'embed not supported')
    let r: EmbedResult
    const started = this.now()
    try {
      r = await client.embed(model, input, timeoutMs)
    }
    catch (err) {
      if (err instanceof OllamaError && err.kind === 'protocol') {
        await this.callLog(task, kind, model, 0, null, 'invalid-output')
        throw new InvalidOutput('invalid embeddings')
      }
      await this.callFailed(task, kind, client, model, err, started)
      throw err
    }
    this.circuit.success()
    this.slowCircuit.success()
    await this.callLog(task, kind, model, r.bytesSent, r.durationMs, 'ok', null, r.timings ?? null)
    return r.embeddings
  }

  /** Seuil de similarité fixé par le dernier banc d'essai réussi du modèle d'embedding. */
  private async similarityThreshold(digest: string): Promise<number | null> {
    const { rows } = await this.deps.db.query<{ output: { similarity_threshold?: unknown } | null }>(
      `SELECT output FROM ai_tasks WHERE kind = 'testbed' AND subject_id = 'embed-finding' AND status = 'done' AND model_digest = $1
        ORDER BY finished_at DESC LIMIT 1`,
      [digest],
    )
    const t = rows[0]?.output?.similarity_threshold
    return typeof t === 'number' && t > 0 && t < 1 ? t : null
  }

  /**
   * I7 : embedding d'un résultat (réutilisé si l'entrée et le modèle n'ont pas
   * changé), puis résultats semblables du même projet, ouverts, au-dessus du
   * seuil du banc d'essai. Rien d'un autre projet n'est lu.
   */
  private async runEmbed(task: AiTaskRow, def: TaskDefinition, client: OllamaLike, choice: { model: string, digest: string }, text: string): Promise<TickResult> {
    const hash = inputHash(def.kind, 'any', text)
    const known = await this.deps.db.query<{ vector: number[] }>(
      'SELECT vector FROM ai_embeddings WHERE finding_id = $1 AND model_digest = $2 AND input_hash = $3',
      [task.subject_id, choice.digest, hash],
    )
    let vector = known.rows[0]?.vector
    if (!vector) {
      try {
        vector = (await this.embedCall(task, def.kind, client, choice.model, [text], def.timeoutMs))[0]!
      }
      catch (err) {
        return await this.failed(task, err, choice, hash)
      }
      await this.deps.db.query(
        `INSERT INTO ai_embeddings (finding_id, model_digest, input_hash, vector) VALUES ($1, $2, $3, $4::real[])
         ON CONFLICT (finding_id, model_digest) DO UPDATE SET input_hash = EXCLUDED.input_hash, vector = EXCLUDED.vector, created_at = now()`,
        [task.subject_id, choice.digest, hash, vector],
      )
    }
    const threshold = await this.similarityThreshold(choice.digest)
    const pool = threshold === null
      ? []
      : (await this.deps.db.query<{ id: string, vector: number[] }>(
          `SELECT e.finding_id AS id, e.vector FROM ai_embeddings e JOIN findings f ON f.id = e.finding_id
            WHERE f.project_id = $1 AND e.model_digest = $2 AND e.finding_id <> $3 AND f.status <> 'fixed'
            ORDER BY e.created_at DESC, e.finding_id LIMIT $4`,
          [task.project_id, choice.digest, task.subject_id, MAX_NEIGHBOUR_POOL],
        )).rows
    const output = { dims: vector.length, threshold, similar: threshold === null ? [] : nearest(vector, pool, threshold) }
    await this.finish(task.id, 'done', { output, model: choice.model, digest: choice.digest, hash })
    return { state: 'worked', taskId: task.id }
  }

  /**
   * Changement de modèle d'embedding : les embeddings faits avec un autre
   * modèle sont recalculés, par lots, à basse priorité (tâches remises en file).
   */
  private async requeueStaleEmbeddings(digest: string): Promise<number> {
    const r = await this.deps.db.query(
      `UPDATE ai_tasks SET status = 'queued', attempts = 0, started_at = NULL, finished_at = NULL
        WHERE id IN (SELECT id FROM ai_tasks WHERE kind = ANY($1::text[]) AND status IN ('done', 'skipped', 'error')
                       AND model_digest IS NOT NULL AND model_digest <> $2
                       AND NOT EXISTS (SELECT 1 FROM ai_tasks n WHERE n.kind = ai_tasks.kind AND n.subject_id = ai_tasks.subject_id
                                         AND (n.status IN ('queued', 'running') OR n.model_digest = $2))
                     ORDER BY finished_at DESC NULLS LAST LIMIT $3)`,
      [EMBED_KINDS, digest, REEMBED_BATCH],
    )
    return r.rowCount ?? 0
  }

  /** Banc d'essai du modèle d'embedding (I23) : précision sur des paires connues, seuil choisi. */
  private async runEmbedTestbed(task: AiTaskRow, client: OllamaLike, choice: { model: string, digest: string }): Promise<TickResult> {
    const suite = EMBED_SUITE
    const texts = [...new Set(suite.pairs.flatMap(p => [p.a, p.b]))]
    const vectors = new Map<string, number[]>()
    try {
      for (let i = 0; i < texts.length; i += EMBED_MAX_INPUTS) {
        const batch = texts.slice(i, i + EMBED_MAX_INPUTS)
        const out = await this.embedCall(task, 'embed-finding', client, choice.model, batch, 120_000)
        batch.forEach((t, j) => vectors.set(t, out[j]!))
      }
    }
    catch (err) {
      if (!(err instanceof InvalidOutput)) return await this.failed(task, err, choice)
      const cases: CaseResult[] = suite.pairs.map(p => ({ id: p.id, ok: false, reason: 'invalid-output' }))
      await this.finish(task.id, 'done', {
        output: { kind: suite.kind, score: 0, threshold: suite.threshold, passed: false, cases, similarity_threshold: null, model: choice.model, digest: choice.digest },
        model: choice.model, digest: choice.digest,
      })
      return { state: 'worked', taskId: task.id }
    }
    const scored = suite.pairs.map(p => ({ id: p.id, similar: p.similar, score: cosine(vectors.get(p.a)!, vectors.get(p.b)!) }))
    const best = chooseThreshold(scored)
    const cases: CaseResult[] = scored.map(s => ({ id: s.id, ok: (s.score >= best.threshold) === s.similar, reason: (s.score >= best.threshold) === s.similar ? 'ok' : 'misclassified' }))
    const passed = best.accuracy >= suite.threshold
    await this.finish(task.id, 'done', {
      output: { kind: suite.kind, score: best.accuracy, threshold: suite.threshold, passed, cases, similarity_threshold: best.threshold, dims: vectors.get(texts[0]!)?.length ?? null, model: choice.model, digest: choice.digest },
      model: choice.model, digest: choice.digest,
    })
    if (!passed) this.log(`testbed failed for embed-finding on ${choice.model}: accuracy ${best.accuracy}`)
    return { state: 'worked', taskId: task.id }
  }

  /** Découverte des modèles et choix par tâche ; banc d'essai lancé pour tout modèle nouveau. */
  private async runProbe(task: AiTaskRow, client: OllamaLike): Promise<TickResult> {
    const started = this.now()
    let version: string
    let models: ModelInfo[]
    try {
      version = await client.version()
      const latency = this.now() - started
      const tags = (await client.tags()).slice(0, MAX_MODELS)
      models = []
      for (const t of tags) models.push(modelInfo(t.name, t.digest, await client.show(t.name)))
      await this.callLog(task, 'probe', null, 0, latency, 'ok')
      this.circuit.success()
      const settings = await loadAiSettings(this.deps.db)
      // 0.7 (contrat 31) : le relais IA des modules prend le modèle de rédaction par défaut.
      const selection = selectModels(models, [...COMPLETION_KINDS, RELAY_KEY], settings.models)
      await this.finish(task.id, 'done', {
        output: { version, latency_ms: latency, models, selection, checked_at: new Date(this.now()).toISOString(), service_version: this.deps.version ?? null },
      })
      for (const kind of TASK_KINDS) {
        const c = choiceFor(selection, kind)
        if (c && (await this.testbedPassed(kind, c.digest)) === null) await this.enqueueInternal('testbed', kind, PRIORITY.testbed)
      }
      if (selection.embedding) {
        const n = await this.requeueStaleEmbeddings(selection.embedding.digest)
        if (n) this.log(`${n} embedding(s) queued again for ${selection.embedding.model}`)
      }
      return { state: 'worked', taskId: task.id }
    }
    catch (err) {
      await this.callFailed(task, 'probe', client, null, err, started)
      // 401/403 : jeton porteur refusé par le proxy placé devant Ollama, cause affichée telle quelle.
      const cause = err instanceof OllamaError
        ? (err.kind === 'http' && (err.status === 401 || err.status === 403) ? 'unauthorized' : err.kind)
        : 'internal'
      await this.finish(task.id, 'error', { error: cause })
      return { state: 'worked', taskId: task.id }
    }
  }

  /** Banc d'essai d'une tâche sur le modèle retenu (I23). */
  private async runTestbed(task: AiTaskRow, client: OllamaLike): Promise<TickResult> {
    const def = TASKS[task.subject_id]
    const probe = await this.latestProbe()
    if (def?.embed) {
      const emb = probe?.selection.embedding
      if (!emb) {
        await this.finish(task.id, 'skipped', { error: 'no-embedding-model' })
        return { state: 'worked', taskId: task.id }
      }
      return await this.runEmbedTestbed(task, client, emb)
    }
    const suite = SUITES[task.subject_id]
    const choice = probe?.selection.tasks[task.subject_id]
    if (!def || !suite || !choice) {
      await this.finish(task.id, 'skipped', { error: def && suite ? 'no-model' : 'unknown-kind' })
      return { state: 'worked', taskId: task.id }
    }
    const cases: CaseResult[] = []
    for (const c of suite.cases) {
      if (cases.length && (await this.yieldToPeople(task))) return { state: 'worked', taskId: task.id }
      try {
        if (def.stream) {
          // I21 : seule la réponse est notée (les libellés des sources citées ne comptent pas).
          const out = await this.generateStream(task, def, client, choice, 'fr', c.input, false)
          cases.push(scoreCase(c, def.stream.scored(out)))
        }
        else {
          const out = await this.generate(task, def, client, choice, 'fr', c.input)
          cases.push(scoreCase(c, out))
        }
      }
      catch (err) {
        if (!(err instanceof InvalidOutput)) {
          // Serveur indisponible : le banc d'essai n'est pas concluant, il sera rejoué.
          return await this.failed(task, err, choice)
        }
        cases.push(scoreCase(c, null))
      }
    }
    const result = summarize(suite, cases)
    await this.finish(task.id, 'done', { output: { ...result, model: choice.model, digest: choice.digest }, model: choice.model, digest: choice.digest })
    if (!result.passed) this.log(`testbed failed for ${suite.kind} on ${choice.model}: score ${result.score}`)
    return { state: 'worked', taskId: task.id }
  }
}
