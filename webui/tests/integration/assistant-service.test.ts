// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9), côté scanoria-ai, contre un vrai PostgreSQL 16 et le faux
// serveur Ollama : texte partiel publié pendant le flux (raisonnement
// caché), annulation par la console qui arrête l'appel, réponse non gardée
// si la tâche a été annulée au dernier morceau, projet exclu jamais envoyé,
// banc d'essai I23 des deux tâches, classement des documents par embeddings
// avec cache, repli lexical si le modèle d'embedding échoue.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type pg from 'pg'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { extractData, startFakeOllama, type FakeOllama } from '../helpers/fake-ollama'
import { AiService, type OllamaLike } from '../../server/ai/service'
import { OllamaClient, OllamaError, type ChatRequest, type ChatResult } from '../../server/ai/ollama'
import { loadEndpoint } from '../../server/ai/config'
import { clearConnectorCache } from '../../server/ai/enqueue'
import type { AssistantInput, Source } from '../../server/ai/tasks/assistant'

type StreamHook = (req: ChatRequest, onText: (v: string) => boolean | Promise<boolean>) => Promise<ChatResult>

describe.skipIf(!DATABASE_URL)('scanoria-ai : réponses en flux de l\'assistant (PostgreSQL réel)', () => {
  let db: TestDatabase
  let pool: pg.Pool
  let fake: FakeOllama
  let dir: string
  let project: string
  let optOut: string
  let clock = 1_000_000
  let hook: StreamHook | null = null
  let embedFails = false

  const service = () => new AiService({
    db: pool,
    now: () => clock,
    loadEndpoint: () => loadEndpoint(join(dir, 'ai.json')),
    clientFor: async (ep) => {
      const real = new OllamaClient({ scheme: ep.scheme, host: ep.host, port: ep.port, addresses: ep.addresses })
      const c: OllamaLike = {
        version: t => real.version(t),
        tags: t => real.tags(t),
        show: (m, t) => real.show(m, t),
        chat: (r, t) => real.chat(r, t),
        embed: (m, i, t) => (embedFails && i.length < 5 ? Promise.reject(new OllamaError('network', 'down')) : real.embed(m, i, t)),
        chatStream: (r, t, on) => (hook ? hook(r, on) : real.chatStream(r, t, on)),
      }
      return c
    },
  })
  const drain = async (max = 400) => {
    const s = service()
    for (let i = 0; i < max; i++) {
      const r = await s.tick()
      if (r.state === 'idle' || (r.state === 'waiting' && r.ms > 0)) return
    }
    throw new Error('queue did not drain')
  }
  const src = (n: number, kind: Source['kind'], text: string, ref = `ARCHITECTURE.md#s${n}`): Source => ({
    n, kind, ref, label: `source ${n}`, url: kind === 'doc' ? `/docs/ARCHITECTURE.md#s${n}` : `/projects/${project}`, text,
  })
  const input = (over: Partial<AssistantInput> = {}): AssistantInput => ({
    question: 'Comment fonctionne la sauvegarde chiffrée ?', context_type: 'project', today: '2026-11-29', history: [], docs_mode: 'lexical',
    sources: [src(1, 'project', 'projet boutique', project)], doc_candidates: [], ...over,
  })
  const enqueue = async (kind: string, projectId: string | null, context: AssistantInput) => (await pool.query<{ id: string }>(
    `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, locale, priority, context)
     VALUES ($1, $2, 'conversation', gen_random_uuid()::text, 'fr', 50, $3) RETURNING id`, [kind, projectId, JSON.stringify(context)],
  )).rows[0]!.id
  const task = async (id: string) => (await pool.query<Record<string, unknown>>('SELECT * FROM ai_tasks WHERE id = $1', [id])).rows[0]!

  beforeAll(async () => {
    db = await createTestDatabase()
    pool = db.pool
    fake = await startFakeOllama()
    dir = mkdtempSync(join(tmpdir(), 'scanoria-ai-stream-'))
    writeFileSync(join(dir, 'ai.json'), JSON.stringify({
      version: 1, enabled: true, url: `http://ollama.exemple.test:${fake.port}`, scheme: 'http', host: 'ollama.exemple.test',
      port: fake.port, addresses: ['127.0.0.1'], insecure: true, token: false, ca: false, literal: false, pinned_at: '2026-11-24T09:00:00Z',
    }))
    process.env.NUXT_AI_ENDPOINT_FILE = join(dir, 'ai.json')
    clearConnectorCache()
    const { p, g } = (await pool.query<{ p: string, g: string }>(
      `SELECT (SELECT id FROM profiles WHERE slug = 'rapide') AS p, (SELECT id FROM gates WHERE slug = 'defaut') AS g`)).rows[0]!
    const mk = async (slug: string, opt: boolean) => (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out) VALUES ($1, $1, 'archive', $2, $3, $4) RETURNING id`,
      [slug, p, g, opt])).rows[0]!.id
    project = await mk('boutique', false)
    optOut = await mk('confidentiel', true)
    // Découverte des modèles et bancs d'essai (dont ceux des deux tâches de l'assistant, en flux).
    await pool.query(`INSERT INTO ai_tasks (kind, subject_type, subject_id, priority) VALUES ('probe', 'testbed', 'connector', 70)`)
    await drain()
  })

  afterAll(async () => {
    delete process.env.NUXT_AI_ENDPOINT_FILE
    clearConnectorCache()
    await fake?.close()
    await db?.drop()
    rmSync(dir, { recursive: true, force: true })
  })

  it('banc d\'essai I23 des deux tâches réussi avec un modèle à raisonnement', async () => {
    const { rows } = await pool.query<{ subject_id: string, output: { passed: boolean, cases: { reason: string }[] } }>(
      `SELECT subject_id, output FROM ai_tasks WHERE kind = 'testbed' AND subject_id LIKE 'assistant-%' AND status = 'done' ORDER BY subject_id`)
    expect(rows.map(r => [r.subject_id, r.output.passed])).toEqual([['assistant-global', true], ['assistant-project', true]])
  })

  it('texte partiel publié pendant le flux, sans le raisonnement, puis sortie finale', async () => {
    const seen: unknown[] = []
    let id = ''
    hook = async (_req, on) => {
      const steps = ['<think>je ', '<think>je réfléchis</think>D\'après', '<think>je réfléchis</think>D\'après [1], la sauvegarde']
      for (const s of steps) {
        clock += 300
        await on(s.replace(/<think>[\s\S]*?<\/think>/, '').replace(/<think>.*$/, ''))
        seen.push((await task(id)).output)
      }
      return { content: `${steps.at(-1)} est chiffrée.`, bytesSent: 10, durationMs: 5 }
    }
    try {
      id = await enqueue('assistant-project', project, input())
      await drain()
    }
    finally {
      hook = null
    }
    expect(seen).toEqual([null, { partial: 'D\'après' }, { partial: 'D\'après [1], la sauvegarde' }])
    const t = await task(id)
    expect(t.status).toBe('done')
    expect(t.output).toMatchObject({ answer: 'D\'après [1], la sauvegarde est chiffrée.', unsourced: false })
    expect((t.output as { citations: { n: number }[] }).citations.map(c => c.n)).toEqual([1])
  })

  it('annulation par la console : l\'appel s\'arrête, rien n\'est gardé', async () => {
    let id = ''
    let calls = 0
    hook = async (_req, on) => {
      for (const s of ['un', 'un deux', 'un deux trois']) {
        clock += 300
        calls++
        if (calls === 2) await pool.query(`UPDATE ai_tasks SET status = 'error', error = 'cancelled' WHERE id = $1`, [id])
        if (!(await on(s))) throw new OllamaError('cancelled', 'cancelled')
      }
      return { content: 'un deux trois', bytesSent: 1, durationMs: 1 }
    }
    try {
      id = await enqueue('assistant-project', project, input())
      await drain()
    }
    finally {
      hook = null
    }
    expect(calls).toBe(2)
    expect(await task(id)).toMatchObject({ status: 'error', error: 'cancelled' })
    const log = await pool.query<{ outcome: string }>('SELECT outcome FROM ai_calls WHERE task_id = $1', [id])
    // Journalisé sans compter comme une panne du serveur (le disjoncteur reste fermé).
    expect(log.rows.map(r => r.outcome)).toEqual(['error'])
  })

  it('annulée après le dernier morceau : la réponse n\'est pas enregistrée', async () => {
    let id = ''
    hook = async () => {
      await pool.query(`UPDATE ai_tasks SET status = 'error', error = 'cancelled' WHERE id = $1`, [id])
      return { content: 'Réponse [1].', bytesSent: 1, durationMs: 1 }
    }
    try {
      id = await enqueue('assistant-project', project, input())
      await drain()
    }
    finally {
      hook = null
    }
    expect(await task(id)).toMatchObject({ status: 'error', error: 'cancelled', output: null })
  })

  it('projet « aucun envoi à l\'IA » : sauté, aucun appel', async () => {
    const before = fake.requests.length
    const id = await enqueue('assistant-project', optOut, input())
    await drain()
    expect(await task(id)).toMatchObject({ status: 'skipped', error: 'opt-out' })
    expect(fake.requests.length).toBe(before)
    // Tâche transverse rattachée à un projet : refusée de même.
    const g = await enqueue('assistant-global', project, input({ context_type: 'global' }))
    await drain()
    expect(await task(g)).toMatchObject({ status: 'skipped', error: 'opt-out' })
  })

  it('documents classés par embeddings, vecteurs gardés en cache ; repli lexical si l\'embedding échoue', async () => {
    const docs = [
      src(1, 'doc', 'Réseau : nftables et pare-feu de l\'appliance.'),
      src(2, 'doc', 'Sauvegarde chiffrée quotidienne de la base et des volumes.'),
      src(3, 'doc', 'Certificats TLS émis par l\'AC interne.'),
      src(4, 'doc', 'Catalogue des modules signé.'),
    ]
    const id = await enqueue('assistant-project', project, input({ doc_candidates: docs }))
    const embedsBefore = fake.requests.filter(r => r.path === '/api/embed').length
    await drain()
    const out = (await task(id)).output as { docs_mode: string }
    expect(out.docs_mode).toBe('embedding')
    const chat = fake.requests.filter(r => r.path === '/api/chat').at(-1)!
    const sent = JSON.parse(chat.body) as { messages: { content: string }[] }
    const data = extractData(sent.messages.at(-1)!.content)!
    // Sauvegarde d'abord, la plus proche de la question ; trois sections gardées, après le projet.
    const kinds = data.sources as { n: number, kind: string, text: string }[]
    expect(kinds.map(k => [k.n, k.kind])).toEqual([[1, 'project'], [2, 'doc'], [3, 'doc'], [4, 'doc']])
    expect(kinds[1]!.text).toContain('Sauvegarde chiffr')
    const cached = await pool.query(`SELECT 1 FROM ai_cache WHERE kind = 'embed-doc'`)
    expect(cached.rowCount).toBe(4)
    const embeds = fake.requests.filter(r => r.path === '/api/embed').slice(embedsBefore)
    expect((JSON.parse(embeds[0]!.body) as { input: string[] }).input.length).toBe(5)

    // Deuxième question : seuls les vecteurs absents (la question) sont calculés.
    const again = await enqueue('assistant-project', project, input({ question: 'Et le pare-feu ?', doc_candidates: docs }))
    const n = fake.requests.filter(r => r.path === '/api/embed').length
    await drain()
    const last = fake.requests.filter(r => r.path === '/api/embed').slice(n)
    expect((JSON.parse(last[0]!.body) as { input: string[] }).input).toEqual(['Et le pare-feu ?'])
    expect(((await task(again)).output as { docs_mode: string }).docs_mode).toBe('embedding')

    embedFails = true
    try {
      const fallback = await enqueue('assistant-project', project, input({ question: 'Et le TLS ?', doc_candidates: docs }))
      await drain()
      expect(await task(fallback)).toMatchObject({ status: 'done' })
      expect(((await task(fallback)).output as { docs_mode: string }).docs_mode).toBe('lexical')
    }
    finally {
      embedFails = false
    }
  })
})
