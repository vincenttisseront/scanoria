// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Serveur Ollama lent contre un vrai PostgreSQL 16 et le faux
// serveur : réponse des tâches lue en flux, délai dépassé d'un serveur qui
// répond encore noté « lent » sans ouvrir le disjoncteur, plafond des
// précalculs, précalculs devenus inutiles écartés, estimation de la file
// fondée sur la durée réelle des appels.

import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import type pg from 'pg'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { startFakeOllama, type FakeOllama } from '../helpers/fake-ollama'
import { AiService, GATE_PATIENCE_MS, type TickResult } from '../../server/ai/service'
import { GATE_PRIORITY_RELAY } from '../../server/ai/gate'
import { OllamaClient } from '../../server/ai/ollama'
import { loadEndpoint, type AiEndpoint } from '../../server/ai/config'
import { AI_EMBED_QUEUE_MAX, AI_PRECOMPUTE_KIND_MAX, AI_PRECOMPUTE_QUEUE_MAX, AI_PRIORITY, clearConnectorCache, enqueueAiTask } from '../../server/ai/enqueue'
import { aiQueueOverview, clearAiQueueOverviewCache, maintainAiQueue, skipResolvedPrecomputes, trimPrecomputeBacklog } from '../../server/ai/queue'
import { latestConnectionTest, requestConnectionTest } from '../../server/ai/console'
import { connectionTestTick } from '../../server/ai/runtime'

describe.skipIf(!DATABASE_URL)('serveur Ollama lent (PostgreSQL réel, faux Ollama)', () => {
  let db: TestDatabase
  let pool: pg.Pool
  let fake: FakeOllama
  let dir: string
  let projectId: string

  const fingerprint = () => randomBytes(32).toString('hex')
  const makeService = (idle = { firstMs: 400, betweenMs: 400 }) => new AiService({
    db: pool,
    loadEndpoint: () => loadEndpoint(join(dir, 'ai.json')),
    clientFor: async ep => new OllamaClient({ scheme: ep.scheme, host: ep.host, port: ep.port, addresses: ep.addresses }),
    idle,
  })
  /** Tâches traitées jusqu'à ce que la file soit vide, attentes du service ignorées. */
  const drain = async (s: AiService, max = 60): Promise<TickResult> => {
    let r: TickResult = { state: 'idle' }
    for (let i = 0; i < max; i++) {
      r = await s.tick()
      if (r.state === 'idle') return r
    }
    return r
  }
  const finding = async (status = 'new') => (await pool.query<{ id: string }>(
    `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, start_line, status, status_reason, status_until)
     VALUES ($1, $2, 'opengrep', 'python.sql', 'sast', 'high', 'SQL query built with string formatting ' || left($2, 8), 'app/db.py', 10, $3,
             CASE WHEN $3 = 'accepted' THEN 'test' END, CASE WHEN $3 = 'accepted' THEN now() + interval '1 day' END) RETURNING id`,
    [projectId, fingerprint(), status],
  )).rows[0]!.id
  const task = async (id: string) => (await pool.query('SELECT status, error, attempts FROM ai_tasks WHERE id = $1', [id])).rows[0] as { status: string, error: string | null, attempts: number }

  beforeAll(async () => {
    db = await createTestDatabase()
    pool = db.pool
    fake = await startFakeOllama()
    dir = mkdtempSync(join(tmpdir(), 'scanoria-ai-slow-'))
    process.env.NUXT_AI_ENDPOINT_FILE = join(dir, 'ai.json')
    const ep: AiEndpoint = {
      version: 1, enabled: true, url: `http://ollama.exemple.test:${fake.port}`, scheme: 'http', host: 'ollama.exemple.test',
      port: fake.port, addresses: ['127.0.0.1'], insecure: true, token: false, ca: false, literal: false, pinned_at: '2026-12-03T09:00:00Z',
    }
    writeFileSync(join(dir, 'ai.json'), JSON.stringify(ep))
    clearConnectorCache()
    const ids = (await pool.query<{ p: string, g: string }>(
      `SELECT (SELECT id FROM profiles WHERE slug = 'rapide') AS p, (SELECT id FROM gates WHERE slug = 'defaut') AS g`)).rows[0]!
    projectId = (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('lent', 'lent', 'archive', $1, $2) RETURNING id`,
      [ids.p, ids.g])).rows[0]!.id
    // Découverte et bancs d'essai faits une fois (serveur normal), réponses lues en flux.
    fake.mode = 'ok'
    const id = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId, priority: 50 })
    await drain(makeService())
    expect(await task(id!)).toMatchObject({ status: 'done' })
  })

  afterAll(async () => {
    delete process.env.NUXT_AI_ENDPOINT_FILE
    clearConnectorCache()
    await fake?.close()
    if (dir) rmSync(dir, { recursive: true, force: true })
    await db?.drop()
  })

  beforeEach(async () => {
    fake.mode = 'ok'
    clearAiQueueOverviewCache()
    await pool.query(`UPDATE ai_tasks SET status = 'skipped' WHERE status IN ('queued', 'running')`)
  })

  it('lit la réponse des tâches en flux, format JSON imposé', () => {
    const chats = fake.requests.filter(r => r.path === '/api/chat').map(r => JSON.parse(r.body) as { stream?: boolean, format?: unknown })
    // L'assistant (I21, texte libre) était déjà lu en flux ; les tâches à sortie structurée le sont aussi.
    const structured = chats.filter(c => !!c.format)
    expect(structured.length).toBeGreaterThan(0)
    expect(structured.filter(c => c.stream !== true)).toEqual([])
  })

  it('serveur qui répond mais trop tard : « lent », disjoncteur fermé, jamais « injoignable »', async () => {
    await pool.query('DELETE FROM ai_calls')
    fake.mode = 'mute-chat'
    const s = makeService()
    const id = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId, priority: 50 })
    await drain(s, 10)
    // Deux tentatives (l'attente est déjà longue), toutes en délai dépassé : la tâche échoue,
    // le serveur n'est pas déclaré en panne, les précalculs sont mis en pause.
    expect(await task(id!)).toMatchObject({ status: 'error', error: 'timeout' })
    expect(s.circuit.state).toBe('closed')
    expect(s.slowCircuit.state).toBe('open')
    const calls = (await pool.query<{ outcome: string, duration_ms: number | null, detail: string | null }>(
      `SELECT outcome, duration_ms, detail FROM ai_calls WHERE task_id = $1 ORDER BY id`, [id])).rows
    expect(calls.map(c => c.outcome)).toEqual(['timeout', 'timeout'])
    expect(calls.every(c => (c.duration_ms ?? 0) >= 350)).toBe(true)
    // Cause journalisée : la requête est partie, aucune réponse n'est revenue.
    expect(calls.map(c => c.detail)).toEqual(['request', 'request'])
    // Une demande en file : la bannière annonce un serveur lent, avec une estimation.
    await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId, priority: 50 })
    const o = await aiQueueOverview(pool, { enabled: true })
    expect(o.circuit).toBe('slow')
    expect(o.estimate_s).not.toBeNull()
    await pool.query(`UPDATE ai_tasks SET status = 'skipped' WHERE status = 'queued'`)
    // Serveur lent : un précalcul attend sans appeler le serveur, une demande d'une personne passe.
    fake.mode = 'ok'
    const chatsBefore = fake.chatCount()
    const pre = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId })
    expect((await s.tick()).state).toBe('waiting')
    expect((await task(pre!)).status).toBe('queued')
    expect(fake.chatCount()).toBe(chatsBefore)
    const asked = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId, priority: 50 })
    await s.tick()
    expect((await task(asked!)).status).toBe('done')
    // Réponse obtenue : la pause est levée, le précalcul repart.
    expect(s.slowCircuit.state).toBe('closed')
    await s.tick()
    expect((await task(pre!)).status).toBe('done')
  })

  it('guichet partagé avec le relais : un précalcul attend sans appeler le serveur, une demande d’une personne passe avant le relais', async () => {
    const s = makeService()
    // Un appel du relais (module K) occupe le serveur.
    await s.gate.acquire(GATE_PRIORITY_RELAY, 'relay')
    const chatsBefore = fake.chatCount()
    const pre = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId })
    expect(await s.tick()).toEqual({ state: 'waiting', ms: 1000 })
    expect((await task(pre!)).status).toBe('queued')
    expect(fake.chatCount()).toBe(chatsBefore)
    // Une demande d'une personne attend son tour au guichet, devant un autre appel du relais.
    const asked = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId, priority: 50 })
    const served = s.tick()
    await new Promise(r => setTimeout(r, 50))
    const order: string[] = []
    const relayNext = s.gate.run(GATE_PRIORITY_RELAY, async () => {
      order.push(`relay:${(await task(asked!)).status}`)
    }, 'relay')
    expect(fake.chatCount()).toBe(chatsBefore)
    s.gate.release()
    await served
    await relayNext
    expect((await task(asked!)).status).toBe('done')
    expect(order).toEqual(['relay:done'])
    await drain(s)
    expect((await task(pre!)).status).toBe('done')
    expect(s.gate.idle).toBe(true)
  })

  it('guichet : un précalcul refusé depuis 10 min prend son tour derrière le relais (aucune famine)', async () => {
    let t = Date.now()
    const s = new AiService({
      db: pool,
      loadEndpoint: () => loadEndpoint(join(dir, 'ai.json')),
      clientFor: async ep => new OllamaClient({ scheme: ep.scheme, host: ep.host, port: ep.port, addresses: ep.addresses }),
      idle: { firstMs: 400, betweenMs: 400 },
      now: () => t,
    })
    await s.gate.acquire(GATE_PRIORITY_RELAY, 'relay')
    const pre = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId })
    expect((await s.tick()).state).toBe('waiting')
    t += GATE_PATIENCE_MS + 1000
    const served = s.tick()
    await new Promise(r => setTimeout(r, 20))
    // Un appel du relais arrivé après lui passe derrière.
    const order: string[] = []
    const later = s.gate.run(GATE_PRIORITY_RELAY, async () => {
      order.push(`relay:${(await task(pre!)).status}`)
    }, 'relay')
    s.gate.release()
    await served
    await later
    expect((await task(pre!)).status).toBe('done')
    expect(order).toEqual(['relay:done'])
  })

  it('serveur muet : disjoncteur ouvert, aucune heure de fin annoncée', async () => {
    await pool.query('DELETE FROM ai_calls')
    fake.mode = 'down'
    const s = makeService()
    await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: await finding(), projectId, priority: 50 })
    for (let i = 0; i < 6 && s.circuit.state !== 'open'; i++) await s.tick()
    expect(s.circuit.state).toBe('open')
    const o = await aiQueueOverview(pool, { enabled: true })
    expect(o).toMatchObject({ circuit: 'open', estimate_s: null })
    expect(o.queued).toBe(1)
  })

  it('plafond des précalculs : les moins urgents d\'abord, la demande d\'une personne toujours', async () => {
    const fill = (n: number, priority: number) => pool.query(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, priority)
       SELECT 'triage-finding', $1, 'finding', gen_random_uuid()::text, $2 FROM generate_series(1, $3)`, [projectId, priority, n])
    await fill(AI_PRECOMPUTE_QUEUE_MAX, AI_PRIORITY.precompute - 5)
    const f = await finding()
    expect(await enqueueAiTask(pool, { kind: 'triage-finding', subjectType: 'finding', subjectId: f, projectId, priority: AI_PRIORITY.precompute - 5 })).toBeNull()
    // Un précalcul urgent entre encore : les moins urgents ne comptent pas pour lui.
    expect(await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: f, projectId })).not.toBeNull()
    await fill(AI_PRECOMPUTE_QUEUE_MAX, AI_PRIORITY.precompute)
    expect(await enqueueAiTask(pool, { kind: 'classify-secret', subjectType: 'finding', subjectId: f, projectId })).toBeNull()
    // Le résumé d'une analyse n'est jamais plafonné.
    expect(await enqueueAiTask(pool, { kind: 'summarize-scan', subjectType: 'scan', subjectId: randomUUID(), projectId })).not.toBeNull()
    expect(await enqueueAiTask(pool, { kind: 'triage-finding', subjectType: 'finding', subjectId: f, projectId, priority: AI_PRIORITY.interactive })).not.toBeNull()
  })

  it('précalcul devenu inutile : écarté au moment de servir et par l\'entretien', async () => {
    const s = makeService()
    const fixed = await finding()
    const id = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: fixed, projectId })
    await pool.query(`UPDATE findings SET status = 'fixed' WHERE id = $1`, [fixed])
    await drain(s, 5)
    expect(await task(id!)).toMatchObject({ status: 'skipped', error: 'subject-resolved' })
    // Pré-tri d'un résultat déjà confirmé par une personne, et explication d'un résultat accepté.
    const confirmed = await finding()
    const accepted = await finding()
    const triage = await enqueueAiTask(pool, { kind: 'triage-finding', subjectType: 'finding', subjectId: confirmed, projectId })
    const explainConfirmed = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: confirmed, projectId })
    const explainAccepted = await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: accepted, projectId })
    const asked = await enqueueAiTask(pool, { kind: 'triage-finding', subjectType: 'finding', subjectId: accepted, projectId, priority: AI_PRIORITY.interactive })
    await pool.query(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, [confirmed])
    await pool.query(`UPDATE findings SET status = 'accepted', status_reason = 'test', status_until = now() + interval '1 day' WHERE id = $1`, [accepted])
    await pool.query(`INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, priority) VALUES ('explain-finding', $1, 'finding', $2, 10)`, [projectId, randomUUID()])
    expect(await skipResolvedPrecomputes(pool)).toBe(2)
    expect(await task(triage!)).toMatchObject({ status: 'skipped', error: 'subject-resolved' })
    expect(await task(explainAccepted!)).toMatchObject({ status: 'skipped', error: 'subject-resolved' })
    expect((await task(explainConfirmed!)).status).toBe('queued')
    // Une demande d'une personne est toujours servie.
    expect((await task(asked!)).status).toBe('queued')
  })

  it('estimation : durée réelle des appels, pas celle des tâches servies par le cache', async () => {
    await pool.query('DELETE FROM ai_calls')
    // Tâches « done » instantanées (cache) : elles ne doivent pas faire croire à un modèle rapide.
    for (let i = 0; i < 3; i++) {
      await pool.query(`INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status, started_at, finished_at)
                        VALUES ('summarize-scan', 'scan', gen_random_uuid()::text, 10, 'done', now() - interval '1 minute', now() - interval '1 minute' + interval '1 second')`)
    }
    await pool.query(`INSERT INTO ai_calls (kind, bytes_sent, duration_ms, outcome) VALUES ('summarize-scan', 100, 900000, 'ok'), ('summarize-scan', 100, 914000, 'ok')`)
    await pool.query(`INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, priority) VALUES ('summarize-scan', $1, 'scan', $2, 10)`, [projectId, randomUUID()])
    const o = await aiQueueOverview(pool, { enabled: true })
    expect(o.next[0]).toMatchObject({ kind: 'summarize-scan', estimate_s: 907 })
    expect(o.circuit).toBe('closed')
  })
  const reachCtx = (files: number) => ({
    index: { languages: ['javascript'], files, truncated: false },
    symbols: ['merge'],
    locations: [{ kind: 'import', path: 'src/app.js', line: 3, symbol: '', module: 'lodash', excerpt: `const _ = require('lodash')` }],
  })
  const queuedOf = async (kind: string) => (await pool.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM ai_tasks WHERE status = 'queued' AND kind = $1`, [kind])).rows[0]!.n
  const fillKind = (kind: string, n: number, priority: number) => pool.query(
    `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, priority, created_at)
     SELECT $1, $2, 'finding', gen_random_uuid()::text, $3, now() - make_interval(secs => g) FROM generate_series(1, $4) g`,
    [kind, projectId, priority, n])

  it('atteignabilité : plafond par type, une autre tâche entre encore', async () => {
    await fillKind('assess-reachability', AI_PRECOMPUTE_KIND_MAX, AI_PRIORITY.precompute)
    const f = await finding()
    expect(await enqueueAiTask(pool, {
      kind: 'assess-reachability', subjectType: 'finding', subjectId: f, projectId, context: reachCtx(10),
    })).toBeNull()
    expect(await enqueueAiTask(pool, { kind: 'explain-finding', subjectType: 'finding', subjectId: f, projectId })).not.toBeNull()
  })

  it('atteignabilité : une nouvelle analyse qui ajoute un fichier ne refait pas une évaluation déjà faite', async () => {
    const f = await finding()
    const { rows } = await pool.query<{ id: string }>(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, priority, status, context, finished_at, model_digest)
       VALUES ('assess-reachability', $1, 'finding', $2, 10, 'done', $3, now(),
               (SELECT output->'selection'->'tasks'->'assess-reachability'->>'digest' FROM ai_tasks
                 WHERE kind = 'probe' AND status = 'done' ORDER BY finished_at DESC LIMIT 1))
       RETURNING id`, [projectId, f, JSON.stringify(reachCtx(10))])
    const again = await enqueueAiTask(pool, {
      kind: 'assess-reachability', subjectType: 'finding', subjectId: f, projectId, context: reachCtx(11),
    })
    expect(again).toBe(rows[0]!.id)
    // Des preuves différentes (nouvel emplacement) donnent bien une nouvelle évaluation.
    const changed = reachCtx(11)
    changed.locations.push({ kind: 'call', path: 'src/merge.js', line: 8, symbol: 'merge', module: 'lodash', excerpt: '_.merge(a, b)' })
    const fresh = await enqueueAiTask(pool, { kind: 'assess-reachability', subjectType: 'finding', subjectId: f, projectId, context: changed })
    expect(fresh).not.toBeNull()
    expect(fresh).not.toBe(rows[0]!.id)
  })

  it('arriéré d\'avant les plafonds : ramené sous eux au premier entretien, critiques et récents gardés', async () => {
    // Situation d'une appliance en 1.1.7 : près de mille vérifications d'atteignabilité en file.
    const critical = (await pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, start_line, status)
       VALUES ($1, $2, 'osv-scanner', 'GHSA-xxxx', 'sca', 'critical', 'lodash', 'package-lock.json', 1, 'new') RETURNING id`,
      [projectId, fingerprint()])).rows[0]!.id
    // La plus ancienne de la file, mais critique : elle reste.
    const kept = (await pool.query<{ id: string }>(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, priority, created_at)
       VALUES ('assess-reachability', $1, 'finding', $2, 10, now() - interval '3 days') RETURNING id`, [projectId, critical])).rows[0]!.id
    await fillKind('assess-reachability', 997, AI_PRIORITY.precompute)
    await fillKind('explain-finding', 60, AI_PRIORITY.precompute)
    await fillKind('triage-finding', 60, AI_PRIORITY.precompute - 5)
    await fillKind('embed-finding', AI_EMBED_QUEUE_MAX + 10, AI_PRIORITY.precompute - 8)
    // Le résumé d'une analyse n'est jamais écarté.
    const summary = await enqueueAiTask(pool, { kind: 'summarize-scan', subjectType: 'scan', subjectId: randomUUID(), projectId })

    const r = await maintainAiQueue(pool, { force: true })
    expect(r?.trimmed).toBe(998 - AI_PRECOMPUTE_KIND_MAX + (AI_PRECOMPUTE_KIND_MAX + 60 + 60 - AI_PRECOMPUTE_QUEUE_MAX) + 10)
    expect(await queuedOf('assess-reachability')).toBe(AI_PRECOMPUTE_KIND_MAX)
    // Total plafonné à 150 : les moins prioritaires (pré-tri, priorité 5) cèdent leur place.
    expect(await queuedOf('explain-finding')).toBe(60)
    expect(await queuedOf('triage-finding')).toBe(AI_PRECOMPUTE_QUEUE_MAX - AI_PRECOMPUTE_KIND_MAX - 60)
    expect(await queuedOf('embed-finding')).toBe(AI_EMBED_QUEUE_MAX)
    expect(await task(kept)).toMatchObject({ status: 'queued' })
    expect(await task(summary!)).toMatchObject({ status: 'queued' })
    // Les plus récentes sont gardées : la plus ancienne des tâches sans gravité est écartée.
    const oldest = (await pool.query<{ status: string, error: string }>(
      `SELECT status, error FROM ai_tasks WHERE kind = 'assess-reachability' AND subject_id <> $1
        ORDER BY created_at LIMIT 1`, [critical])).rows[0]!
    expect(oldest).toEqual({ status: 'skipped', error: 'over-cap' })
    // La bannière le dit, et le compte en file est honnête.
    clearAiQueueOverviewCache()
    const o = await aiQueueOverview(pool, { enabled: true })
    expect(o.trimmed_24h).toBe(r!.trimmed)
    expect(o.queued).toBe(AI_PRECOMPUTE_QUEUE_MAX + AI_EMBED_QUEUE_MAX + 1)
    // Un second passage n'écarte plus rien.
    expect(await trimPrecomputeBacklog(pool)).toBe(0)
  })
  it('test de connexion : servi hors de la file, pas à pas, disjoncteurs refermés s\'il réussit', async () => {
    const s = makeService()
    const id = await requestConnectionTest(pool, null)
    expect(id).not.toBeNull()
    // Une seconde demande rapprochée reprend la première.
    expect(await requestConnectionTest(pool, null)).toBe(id)
    // La file ordinaire ne le prend jamais.
    expect((await s.tick()).state).toBe('idle')
    expect((await task(id!)).status).toBe('queued')
    // Serveur déclaré injoignable par la file : le test réussi le rouvre aussitôt.
    for (let i = 0; i < 5; i++) s.circuit.failure(Date.now())
    expect(s.circuit.state).toBe('open')
    const ep = await loadEndpoint(join(dir, 'ai.json'))
    const target = { scheme: 'http' as const, host: 'ollama.exemple.test', port: fake.port, addresses: ['127.0.0.1'] }
    const worked = await connectionTestTick({ db: pool, runtimeDir: dir, version: '9.9.9' }, s,
      async () => ({ target, client: new OllamaClient(target) }))
    expect(worked).toBe(true)
    expect(ep.enabled).toBe(true)
    expect(s.circuit.state).toBe('closed')
    const r = await latestConnectionTest(pool, '9.9.8')
    expect(r.test).toMatchObject({ state: 'done', service_version: '9.9.9', version_mismatch: true })
    const steps = r.test!.steps as { step: string, status: string }[]
    expect(steps.map(x => `${x.step}:${x.status}`)).toEqual(['addresses:ok', 'tcp:ok', 'tls:skipped', 'version:ok', 'tags:ok', 'generation:ok'])
    // Plus rien à servir.
    expect(await connectionTestTick({ db: pool, runtimeDir: dir }, s)).toBe(false)
  })

  it('test de connexion : port fermé, service ancien ou arrêté signalés', async () => {
    const s = makeService()
    await requestConnectionTest(pool, null)
    const closed = { scheme: 'http' as const, host: 'ollama.exemple.test', port: 9, addresses: ['127.0.0.1'] }
    await connectionTestTick({ db: pool, runtimeDir: dir, version: '9.9.9' }, s, async () => ({ target: closed, client: new OllamaClient(closed) }))
    const r = await latestConnectionTest(pool, '9.9.9')
    expect(r.test).toMatchObject({ state: 'failed', version_mismatch: false })
    const steps = r.test!.steps as { step: string, status: string, detail: Record<string, unknown> }[]
    expect(steps[1]).toMatchObject({ step: 'tcp', status: 'fail', detail: { code: 'ECONNREFUSED' } })
    expect(steps.slice(2).every(x => x.status === 'skipped')).toBe(true)
    // Service d'une version antérieure : la tâche inconnue est écartée par sa file.
    const old = await requestConnectionTest(pool, null)
    await pool.query(`UPDATE ai_tasks SET status = 'skipped', error = 'unknown-kind', finished_at = now() WHERE id = $1`, [old])
    expect((await latestConnectionTest(pool, '9.9.9')).test).toMatchObject({ state: 'old-service' })
    // Service arrêté ou figé : la demande reste en file.
    const stuck = await requestConnectionTest(pool, null)
    expect((await latestConnectionTest(pool, '9.9.9')).test).toMatchObject({ state: 'pending' })
    await pool.query(`UPDATE ai_tasks SET created_at = now() - interval '10 minutes' WHERE kind = 'connection-test' AND id <> $1`, [stuck])
    await pool.query(`UPDATE ai_tasks SET created_at = now() - interval '1 minute' WHERE id = $1`, [stuck])
    expect((await latestConnectionTest(pool, '9.9.9')).test).toMatchObject({ state: 'not-picked' })
  })

  it('test de connexion : client construit par défaut, erreur interne, connecteur retiré', async () => {
    const s = makeService()
    const logs: string[] = []
    const opts = { db: pool, runtimeDir: dir, version: '9.9.9', log: (m: string) => void logs.push(m) }
    // Construction par défaut : adresses épinglées et port lus dans ai.json (faux serveur).
    await requestConnectionTest(pool, null)
    expect(await connectionTestTick(opts, s)).toBe(true)
    const steps = (await latestConnectionTest(pool, '9.9.9')).test!.steps as { step: string, status: string }[]
    expect(steps.find(x => x.step === 'version')?.status).toBe('ok')
    expect(logs.at(-1)).toMatch(/^connection test: /)
    // Erreur interne pendant la construction : tâche en erreur, consignée.
    await requestConnectionTest(pool, null)
    await connectionTestTick(opts, s, async () => {
      throw new Error('boom')
    })
    expect((await latestConnectionTest(pool, '9.9.9')).test).toMatchObject({ state: 'error', error: 'internal', service_version: '9.9.9' })
    expect(logs.at(-1)).toBe('connection test error: boom')
    // Connecteur retiré entre la demande et la prise en charge.
    await requestConnectionTest(pool, null)
    const file = join(dir, 'ai.json')
    const saved = readFileSync(file, 'utf8')
    writeFileSync(file, JSON.stringify({ version: 1, enabled: false }))
    try {
      expect(await connectionTestTick(opts, s)).toBe(true)
    }
    finally {
      writeFileSync(file, saved)
    }
    expect((await latestConnectionTest(pool, '9.9.9')).test).toMatchObject({ state: 'disabled' })
  })
})
