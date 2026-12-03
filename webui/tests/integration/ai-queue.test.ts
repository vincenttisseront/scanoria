// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Entretien de la file IA contre un vrai PostgreSQL 16 : plafond et rotation
// des bancs d'essai nocturnes (I23, G14), expiration des tâches périmées,
// purge des lignes terminées sans valeur durable, et banc d'essai nocturne
// qui rend la main à une demande interactive.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { clearConnectorCache } from '../../server/ai/enqueue'
import { AI_DEFAULT_TASK_SECONDS, AI_QUEUE_EXPIRY, AI_QUEUE_RETENTION, aiQueueOverview, clearAiQueueOverviewCache, expireAiTasks, maintainAiQueue, purgeAiTasks, queueClass } from '../../server/ai/queue'
import { enqueueNightlyAiTestbeds, NIGHTLY_AI_BACKLOG_LIMIT, NIGHTLY_AI_TESTBED_CAP, NIGHTLY_AI_TESTBED_PRIORITY } from '../../server/vigilance/canaries'
import { AiService, type OllamaLike } from '../../server/ai/service'
import { loadEndpoint, type AiEndpoint } from '../../server/ai/config'
import { SUITES } from '../../server/ai/testbed'

interface NewTask {
  kind: string
  subject?: string
  subjectType?: string
  priority: number
  status: string
  createdH?: number
  finishedH?: number | null
  digest?: string | null
  output?: unknown
}

const DIGEST = `sha256:${'d'.repeat(64)}`

describe.skipIf(!DATABASE_URL)('entretien de la file IA (PostgreSQL réel)', () => {
  let db: TestDatabase
  let dir: string
  const prevEnv = process.env.NUXT_AI_ENDPOINT_FILE

  const endpoint = (enabled: boolean): AiEndpoint => (enabled
    ? {
        version: 1, enabled: true, url: 'http://ollama.exemple.test:11434', scheme: 'http', host: 'ollama.exemple.test',
        port: 11434, addresses: ['192.0.2.10'], insecure: true, token: false, ca: false, literal: false, pinned_at: '2026-12-01T09:00:00Z',
      }
    : { version: 1, enabled: false }) as AiEndpoint
  const setConnector = (enabled: boolean) => {
    writeFileSync(join(dir, 'ai.json'), JSON.stringify(endpoint(enabled)))
    clearConnectorCache()
  }
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params)
  /** Tâche insérée telle quelle (dates en heures dans le passé). */
  const task = async (t: NewTask) => {
    const r = await q(
      `INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status, created_at, started_at, finished_at, model_digest, output)
       VALUES ($1, $2, $3, $4, $5, now() - $6::float8 * interval '1 hour', CASE WHEN $7::float8 IS NULL THEN NULL ELSE now() - $7::float8 * interval '1 hour' END,
               CASE WHEN $7::float8 IS NULL THEN NULL ELSE now() - $7::float8 * interval '1 hour' END, $8, $9) RETURNING id::text`,
      [t.kind, t.subjectType ?? (t.kind === 'testbed' || t.kind === 'probe' ? 'testbed' : 'appliance'), t.subject ?? 'connector', t.priority, t.status,
        t.createdH ?? 0, t.finishedH ?? null, t.digest ?? null, t.output === undefined ? null : JSON.stringify(t.output)])
    return r.rows[0]!.id as string
  }
  const statusOf = async (id: string) => (await q('SELECT status, error FROM ai_tasks WHERE id = $1', [id])).rows[0] as { status: string, error: string | null } | undefined

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = mkdtempSync(join(tmpdir(), 'scanoria-aiqueue-'))
    process.env.NUXT_AI_ENDPOINT_FILE = join(dir, 'ai.json')
  })
  afterAll(async () => {
    if (prevEnv === undefined) delete process.env.NUXT_AI_ENDPOINT_FILE
    else process.env.NUXT_AI_ENDPOINT_FILE = prevEnv
    clearConnectorCache()
    await db?.drop()
    rmSync(dir, { recursive: true, force: true })
  })
  beforeEach(async () => {
    await q('DELETE FROM ai_tasks')
    setConnector(true)
  })

  describe('bancs d’essai nocturnes', () => {
    const kinds = Array.from({ length: 15 }, (_, i) => `kind-${String(i).padStart(2, '0')}`)

    it('plafonnés par nuit et rejoués à tour de rôle, le plus ancien d’abord', async () => {
      for (const [i, k] of kinds.entries()) await task({ kind: 'testbed', subject: k, priority: 80, status: 'done', createdH: 100, finishedH: 100 - i, digest: DIGEST })
      expect(await enqueueNightlyAiTestbeds(db.pool)).toBe(NIGHTLY_AI_TESTBED_CAP)
      const queued = (await q(`SELECT subject_id, priority FROM ai_tasks WHERE status = 'queued' ORDER BY subject_id`)).rows
      // Les plus anciennement vérifiés : kind-00, kind-01, kind-02.
      expect(queued).toEqual(kinds.slice(0, NIGHTLY_AI_TESTBED_CAP).map(k => ({ subject_id: k, priority: NIGHTLY_AI_TESTBED_PRIORITY })))
      // Une seconde passe n'en ajoute pas en double : elle prend les suivants.
      expect(await enqueueNightlyAiTestbeds(db.pool)).toBe(NIGHTLY_AI_TESTBED_CAP)
      expect((await q(`SELECT count(DISTINCT subject_id)::int AS n FROM ai_tasks WHERE status = 'queued'`)).rows[0].n).toBe(2 * NIGHTLY_AI_TESTBED_CAP)
    })

    it('aucun ajout quand la file est déjà chargée, ni sans connecteur', async () => {
      await task({ kind: 'testbed', subject: 'explain-finding', priority: 80, status: 'done', createdH: 50, finishedH: 50, digest: DIGEST })
      for (let i = 0; i < NIGHTLY_AI_BACKLOG_LIMIT; i++) await task({ kind: 'explain-appliance', subject: `s-${i}`, priority: 10, status: 'queued' })
      expect(await enqueueNightlyAiTestbeds(db.pool)).toBe(0)
      await q(`DELETE FROM ai_tasks WHERE status = 'queued'`)
      setConnector(false)
      expect(await enqueueNightlyAiTestbeds(db.pool)).toBe(0)
      setConnector(true)
      expect(await enqueueNightlyAiTestbeds(db.pool)).toBe(1)
    })
  })

  describe('expiration', () => {
    it('banc d’essai nocturne, demande interactive et précalcul périmés passent en « expired »', async () => {
      const oldNightly = await task({ kind: 'testbed', subject: 'a', priority: NIGHTLY_AI_TESTBED_PRIORITY, status: 'queued', createdH: AI_QUEUE_EXPIRY.nightlyTestbedHours + 1 })
      const freshNightly = await task({ kind: 'testbed', subject: 'b', priority: NIGHTLY_AI_TESTBED_PRIORITY, status: 'queued', createdH: 2 })
      const newModelTestbed = await task({ kind: 'testbed', subject: 'c', priority: 80, status: 'queued', createdH: 500 })
      const probe = await task({ kind: 'probe', priority: 90, status: 'queued', createdH: 500 })
      const oldInteractive = await task({ kind: 'diagnose-appliance', subject: 'x', priority: 50, status: 'queued', createdH: AI_QUEUE_EXPIRY.interactiveHours + 1 })
      const freshInteractive = await task({ kind: 'diagnose-appliance', subject: 'y', priority: 50, status: 'queued', createdH: 1 })
      const oldPrecompute = await task({ kind: 'diagnose-appliance', subject: 'z', priority: 10, status: 'queued', createdH: AI_QUEUE_EXPIRY.precomputeHours + 1 })
      const midPrecompute = await task({ kind: 'diagnose-appliance', subject: 'w', priority: 10, status: 'queued', createdH: 48 })
      const running = await task({ kind: 'diagnose-appliance', subject: 'v', priority: 50, status: 'running', createdH: 100 })
      // Embedding remis en file après un changement de modèle (created_at ancien) : jamais expiré.
      const requeuedEmbed = await task({ kind: 'embed-finding', subjectType: 'finding', subject: 'e1', priority: 2, status: 'queued', createdH: AI_QUEUE_EXPIRY.precomputeHours + 100 })
      expect(await expireAiTasks(db.pool)).toBe(3)
      for (const id of [oldNightly, oldInteractive, oldPrecompute]) expect(await statusOf(id)).toEqual({ status: 'skipped', error: 'expired' })
      for (const id of [freshNightly, newModelTestbed, probe, freshInteractive, midPrecompute, requeuedEmbed]) expect((await statusOf(id))!.status).toBe('queued')
      expect((await statusOf(running))!.status).toBe('running')
    })
  })

  describe('purge', () => {
    it('supprime erreurs anciennes et bancs d’essai remplacés, garde le cache et le dernier de chaque modèle', async () => {
      const day = 24
      const oldError = await task({ kind: 'diagnose-appliance', subject: 'e', priority: 10, status: 'error', createdH: (AI_QUEUE_RETENTION.failedDays + 1) * day, finishedH: (AI_QUEUE_RETENTION.failedDays + 1) * day })
      const recentError = await task({ kind: 'diagnose-appliance', subject: 'f', priority: 10, status: 'skipped', createdH: 2 * day, finishedH: 2 * day })
      const oldDone = await task({ kind: 'diagnose-appliance', subject: 'g', priority: 10, status: 'done', createdH: 400 * day, finishedH: 400 * day, output: { ok: true } })
      const tbOld = await task({ kind: 'testbed', subject: 'explain-finding', priority: 5, status: 'done', createdH: 20 * day, finishedH: 20 * day, digest: DIGEST, output: { passed: true } })
      const tbLatest = await task({ kind: 'testbed', subject: 'explain-finding', priority: 5, status: 'done', createdH: 10 * day, finishedH: 10 * day, digest: DIGEST, output: { passed: true } })
      const tbOtherModel = await task({ kind: 'testbed', subject: 'explain-finding', priority: 80, status: 'done', createdH: 60 * day, finishedH: 60 * day, digest: `sha256:${'e'.repeat(64)}`, output: { passed: false } })
      const tbRecentSuperseded = await task({ kind: 'testbed', subject: 'summarize-scan', priority: 5, status: 'done', createdH: 3 * day, finishedH: 3 * day, digest: DIGEST, output: { passed: true } })
      await task({ kind: 'testbed', subject: 'summarize-scan', priority: 5, status: 'done', createdH: 1 * day, finishedH: 1 * day, digest: DIGEST, output: { passed: true } })
      const probeOld = await task({ kind: 'probe', priority: 90, status: 'done', createdH: 40 * day, finishedH: 40 * day, output: { selection: {} } })
      const probeLatest = await task({ kind: 'probe', priority: 90, status: 'done', createdH: 35 * day, finishedH: 35 * day, output: { selection: {} } })
      // Banc d'essai réussi il y a 45 j puis en erreur il y a 35 j (même modèle) : la ligne en erreur, la plus récente, reste.
      const tbDone45 = await task({ kind: 'testbed', subject: 'classify-secret', priority: 5, status: 'done', createdH: 45 * day, finishedH: 45 * day, digest: DIGEST, output: { passed: true } })
      const tbError35 = await task({ kind: 'testbed', subject: 'classify-secret', priority: 5, status: 'error', createdH: 35 * day, finishedH: 35 * day, digest: DIGEST })
      const probeErrorOnly = await task({ kind: 'probe', subject: 'other', priority: 90, status: 'error', createdH: 90 * day, finishedH: 90 * day })
      expect(await purgeAiTasks(db.pool)).toBe(4)
      expect(await statusOf(tbDone45)).toBeUndefined()
      expect(await statusOf(tbError35)).toBeDefined()
      expect(await statusOf(probeErrorOnly)).toBeDefined()
      for (const id of [oldError, tbOld, probeOld]) expect(await statusOf(id)).toBeUndefined()
      for (const id of [recentError, oldDone, tbLatest, tbOtherModel, tbRecentSuperseded, probeLatest]) expect(await statusOf(id)).toBeDefined()
      // Passage suivant : rien de plus.
      expect(await purgeAiTasks(db.pool)).toBe(0)
    })

    it('purge par lots et entretien limité à un passage par quart d’heure', async () => {
      for (let i = 0; i < 5; i++) await task({ kind: 'diagnose-appliance', subject: `p${i}`, priority: 10, status: 'error', createdH: 2000, finishedH: 2000 })
      expect(await purgeAiTasks(db.pool, 2)).toBe(2)
      expect(await maintainAiQueue(db.pool, { force: true })).toEqual({ expired: 0, trimmed: 0, purged: 3 })
      expect(await maintainAiQueue(db.pool)).toBeNull()
    })
  })

  describe('banc d’essai nocturne et demande interactive', () => {
    it('banc d’essai attendu par une demande : le banc nocturne en file est remplacé à haute priorité', async () => {
      const s = new AiService({ db: db.pool, loadEndpoint: () => loadEndpoint(join(dir, 'ai.json')), clientFor: async () => {
        throw new Error('unused')
      } })
      const nightly = await task({ kind: 'testbed', subject: 'explain-finding', priority: NIGHTLY_AI_TESTBED_PRIORITY, status: 'queued', createdH: 1 })
      await s.enqueueInternal('testbed', 'explain-finding', 80)
      expect(await statusOf(nightly)).toEqual({ status: 'skipped', error: 'superseded' })
      const rows = (await q(`SELECT priority FROM ai_tasks WHERE kind = 'testbed' AND status = 'queued'`)).rows
      expect(rows).toEqual([{ priority: 80 }])
      // Déjà à haute priorité : pas de doublon.
      await s.enqueueInternal('testbed', 'explain-finding', 80)
      expect((await q(`SELECT count(*)::int AS n FROM ai_tasks WHERE kind = 'testbed' AND status = 'queued'`)).rows[0].n).toBe(1)
    })
    it('le banc d’essai rend la main entre deux cas, sans perdre de tentative', async () => {
      const kind = Object.keys(SUITES).find(k => SUITES[k]!.cases.length >= 2)!
      await task({ kind: 'probe', priority: 90, status: 'done', createdH: 1, finishedH: 1, output: {
        selection: { tasks: { [kind]: { model: 'qwen-test:14b', digest: DIGEST, reason: 'only-model', context: 8192 } }, embedding: null },
      } })
      const tb = await task({ kind: 'testbed', subject: kind, priority: NIGHTLY_AI_TESTBED_PRIORITY, status: 'queued', createdH: 1 })
      let calls = 0
      let interactive: string | undefined
      const client: OllamaLike = {
        version: async () => '0.12.0',
        tags: async () => [],
        show: async () => ({}),
        chat: async () => {
          calls++
          // Pendant le premier cas, une personne fait une demande.
          if (calls === 1) interactive = await task({ kind: 'diagnose-appliance', subject: 'now', priority: 50, status: 'queued' })
          return { content: '{}', bytesSent: 10, durationMs: 5 }
        },
      }
      const s = new AiService({
        db: db.pool,
        loadEndpoint: () => loadEndpoint(join(dir, 'ai.json')),
        clientFor: async () => client,
      })
      expect(await s.tick()).toEqual({ state: 'worked', taskId: tb })
      expect(calls).toBe(1)
      const row = (await q('SELECT status, attempts, started_at FROM ai_tasks WHERE id = $1', [tb])).rows[0]
      expect(row).toMatchObject({ status: 'queued', attempts: 0, started_at: null })
      expect(interactive).toBeDefined()
      // La demande de la personne passe ensuite en premier.
      const next = (await q(`SELECT id::text FROM ai_tasks WHERE status = 'queued' ORDER BY priority DESC, created_at LIMIT 1`)).rows[0].id
      expect(next).toBe(interactive)
    })
  })

  describe('vue d’ensemble (bannière de la page Santé)', () => {
    it('classes dans l’ordre de service, tâche en cours, durée estimée d’après l’historique', async () => {
      // Historique : explain-finding 120 s, banc d'essai de triage-finding 300 s. Sans appel
      // journalisé, la durée des tâches sert de repli (la durée des appels est testée dans ai-slow-server).
      await q('DELETE FROM ai_calls')
      for (let i = 0; i < 3; i++) {
        await q(`INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status, created_at, started_at, finished_at)
                 VALUES ('explain-finding', 'finding', gen_random_uuid()::text, 10, 'done', now() - interval '2 hours', now() - interval '2 hours', now() - interval '2 hours' + interval '120 seconds')`)
      }
      await q(`INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status, created_at, started_at, finished_at, model_digest)
               VALUES ('testbed', 'testbed', 'triage-finding', 80, 'done', now() - interval '3 hours', now() - interval '3 hours', now() - interval '3 hours' + interval '300 seconds', $1)`, [DIGEST])
      await q(`INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status, created_at, started_at)
               VALUES ('testbed', 'testbed', 'triage-finding', 5, 'running', now() - interval '10 minutes', now() - interval '100 seconds')`)
      await task({ kind: 'explain-finding', subjectType: 'finding', subject: 'f1', priority: 10, status: 'queued', createdH: 0.5 })
      await task({ kind: 'diagnose-appliance', subject: 'd1', priority: 50, status: 'queued', createdH: 0.1 })
      await task({ kind: 'testbed', subject: 'summarize-scan', priority: 5, status: 'queued', createdH: 1 })
      await task({ kind: 'diagnose-appliance', subject: 'old', priority: 10, status: 'skipped', createdH: 2, finishedH: 1 })
      await q(`UPDATE ai_tasks SET error = 'expired' WHERE subject_id = 'old'`)

      clearAiQueueOverviewCache()
      const o = await aiQueueOverview(db.pool, { enabled: true })
      expect(o.queued).toBe(3)
      expect(o.by_class).toEqual([{ class: 'interactive', n: 1 }, { class: 'precompute', n: 1 }, { class: 'nightly-testbed', n: 1 }])
      expect(o.next.map(i => [i.kind, i.class])).toEqual([['diagnose-appliance', 'interactive'], ['explain-finding', 'precompute'], ['testbed', 'nightly-testbed']])
      expect(o.next[1]!.estimate_s).toBe(120)
      expect(o.running).toMatchObject({ kind: 'testbed', subject: 'triage-finding', class: 'nightly-testbed', estimate_s: 300 })
      expect(o.running!.elapsed_s).toBeGreaterThanOrEqual(99)
      // 300 - 100 (en cours) + 60 (inconnu) + 120 + 60 (inconnu)
      expect(o.estimate_s).toBeGreaterThanOrEqual(2 * AI_DEFAULT_TASK_SECONDS + 120 + 195)
      expect(o.estimate_s).toBeLessThanOrEqual(2 * AI_DEFAULT_TASK_SECONDS + 120 + 201)
      expect(o.estimate_partial).toBe(true)
      expect(o.expired_24h).toBe(1)
      expect(o.circuit).toBe('closed')
    })

    it('file vide, disjoncteur ouvert, classes', async () => {
      await q(`INSERT INTO ai_calls (kind, bytes_sent, outcome) VALUES ('probe', 0, 'error'), ('probe', 0, 'error'), ('probe', 0, 'circuit-open')`)
      clearAiQueueOverviewCache()
      const o = await aiQueueOverview(db.pool, { enabled: true })
      expect(o).toMatchObject({ queued: 0, running: null, next: [], estimate_s: null, circuit: 'open' })
      expect((await aiQueueOverview(db.pool, { enabled: false })).circuit).toBe('closed')
      await aiQueueOverview(db.pool, { enabled: true })
      // Relue au plus toutes les 30 s : une nouvelle tâche n'apparaît qu'après.
      await task({ kind: 'diagnose-appliance', subject: 'c1', priority: 50, status: 'queued' })
      expect((await aiQueueOverview(db.pool, { enabled: true })).queued).toBe(0)
      expect((await aiQueueOverview(db.pool, { enabled: true, now: Date.now() + 31_000 })).queued).toBe(1)
      await q('DELETE FROM ai_calls')
      expect([queueClass('probe', 90), queueClass('testbed', 80), queueClass('testbed', 5), queueClass('x', 50), queueClass('x', 2)])
        .toEqual(['probe', 'model-testbed', 'nightly-testbed', 'interactive', 'precompute'])
    })
  })
})
