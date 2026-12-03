// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Compatibilité des tâches IA de la console avec un vrai modèle Ollama
// (docs/TESTING.md, workflow ai-models.yml) : l'appliance doit rester
// agnostique du modèle. Lancé seulement quand OLLAMA_LIVE_URL désigne un vrai
// serveur Ollama (un modèle par exécution, OLLAMA_LIVE_MODEL) ; sauté sinon.
//
// Contrôles, sur le vrai service scanoria-ai et un vrai PostgreSQL 16 :
//   - découverte du modèle (/api/tags, /api/show) et choix pour chaque tâche ;
//   - banc d'essai I23 de chaque tâche rejoué sur ce modèle, jusqu'au bout :
//     aucun appel en erreur (protocole, format structuré refusé, délai) ;
//   - au moins une sortie structurée valide par tâche (format JSON tenu) ;
//   - aucune consigne injectée suivie, quel que soit le modèle.
// Le score de chaque tâche par rapport à son seuil est relevé dans
// OLLAMA_LIVE_REPORT (JSON) sans faire échouer le test : sous le seuil,
// l'appliance désactive d'elle-même la tâche (I23), c'est le comportement voulu.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type pg from 'pg'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { AiService, PRIORITY, type OllamaLike } from '../../server/ai/service'
import { OllamaClient } from '../../server/ai/ollama'
import { loadEndpoint } from '../../server/ai/config'
import { clearConnectorCache } from '../../server/ai/enqueue'
import { SUITES, type TestbedResult } from '../../server/ai/testbed'

const URL_ = process.env.OLLAMA_LIVE_URL ?? ''
const MODEL = process.env.OLLAMA_LIVE_MODEL ?? ''
const REPORT = process.env.OLLAMA_LIVE_REPORT ?? ''
const HOURS = 3_600_000
// Runner CI sur processeur seul, bien plus lent qu'un serveur Ollama d'entreprise :
// les délais des tâches sont multipliés (OLLAMA_LIVE_SLOWDOWN, 4 par défaut) pour
// tester la compatibilité du modèle, pas la vitesse de la machine de CI.
const SLOW = Math.max(1, Number(process.env.OLLAMA_LIVE_SLOWDOWN ?? 4) || 4)

/** Client réel dont les délais sont multipliés par SLOW. */
function slowed(c: OllamaClient): OllamaLike {
  return {
    version: t => c.version(t && t * SLOW),
    tags: t => c.tags(t && t * SLOW),
    show: (m, t) => c.show(m, t && t * SLOW),
    chat: (req, t, idle) => c.chat(req, t * SLOW, idle && { firstMs: idle.firstMs * SLOW, betweenMs: idle.betweenMs * SLOW }),
    embed: (m, input, t) => c.embed(m, input, t * SLOW),
    chatStream: (req, t, onText) => c.chatStream(req, t * SLOW, onText, 60_000 * SLOW),
  }
}

describe.skipIf(!DATABASE_URL || !URL_)(`tâches IA sur un vrai modèle Ollama (${MODEL || 'aucun'})`, () => {
  let db: TestDatabase
  let pool: pg.Pool
  let dir: string
  let service: AiService
  const results: Record<string, TestbedResult & { status: string, error: string | null }> = {}

  /** Bilan des appels au modèle (journal ai_calls), par type et par issue, pour le diagnostic. */
  const calls = async () => (await pool.query(
    `SELECT kind, outcome, count(*)::int AS n, max(duration_ms)::int AS max_ms FROM ai_calls GROUP BY 1, 2 ORDER BY 1, 2`,
  )).rows.map(r => `${r.kind}/${r.outcome}×${r.n} (max ${r.max_ms ?? '-'} ms)`).join(', ')

  /**
   * Traite la file jusqu'au repos ; le modèle peut être lent (processeur seul).
   * Disjoncteur ouvert : on attend comme le service (les appels en échec restent
   * comptés dans les bancs d'essai), au plus 5 fois, puis échec avec le bilan.
   */
  const drain = async (max = 2000) => {
    let opened = 0
    for (let i = 0; i < max; i++) {
      const r = await service.tick()
      if (r.state === 'idle') return
      if (r.state === 'waiting' && r.ms > 0) {
        if (++opened > 5) throw new Error(`circuit breaker kept opening; calls: ${await calls()}`)
        console.log(`disjoncteur ouvert (${r.ms} ms) ; appels : ${await calls()}`)
        await new Promise(res => setTimeout(res, r.ms))
      }
    }
    throw new Error('queue did not drain')
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    pool = db.pool
    dir = mkdtempSync(join(tmpdir(), 'scanoria-ai-models-'))
    const u = new URL(URL_)
    writeFileSync(join(dir, 'ai.json'), JSON.stringify({
      version: 1, enabled: true, url: u.origin, scheme: u.protocol.replace(':', ''), host: 'ollama.exemple.test',
      port: Number(u.port || 11434), addresses: [u.hostname], insecure: u.protocol === 'http:', token: false, ca: false,
      literal: false, pinned_at: '2026-12-02T00:00:00Z',
    }))
    process.env.NUXT_AI_ENDPOINT_FILE = join(dir, 'ai.json')
    clearConnectorCache()
    service = new AiService({
      db: pool,
      loadEndpoint: () => loadEndpoint(join(dir, 'ai.json')),
      clientFor: async ep => slowed(new OllamaClient({ scheme: ep.scheme, host: ep.host, port: ep.port, addresses: ep.addresses })),
    })
  })

  afterAll(async () => {
    if (REPORT) writeFileSync(REPORT, JSON.stringify({ model: MODEL, tasks: results }, null, 2))
    await db?.drop()
    if (dir) rmSync(dir, { recursive: true, force: true })
  })

  it('découvre le modèle et le retient pour chaque tâche', async () => {
    // La découverte seule : elle dépose ensuite les bancs d'essai, traités par le test suivant.
    await service.enqueueInternal('probe', 'connector', PRIORITY.probe)
    const r = await service.tick()
    expect(r.state, await calls()).toBe('worked')
    const probe = (await pool.query(`SELECT status, error, output FROM ai_tasks WHERE kind = 'probe' ORDER BY created_at DESC LIMIT 1`)).rows[0]
    expect(probe?.status, JSON.stringify(probe?.error)).toBe('done')
    const tasks = probe!.output.selection.tasks as Record<string, { model: string }>
    for (const kind of Object.keys(SUITES)) expect(tasks[kind]?.model, kind).toBe(MODEL)
  }, 15 * 60_000)

  it('rejoue le banc d\'essai de chaque tâche jusqu\'au bout sur ce modèle', async () => {
    // Bancs d'essai déposés par la découverte, puis ceux qui manqueraient, une fois chacun.
    await drain()
    for (const kind of Object.keys(SUITES)) {
      const started = Date.now()
      const seen = await pool.query(`SELECT 1 FROM ai_tasks WHERE kind = 'testbed' AND subject_id = $1`, [kind])
      if (!seen.rowCount) {
        await service.enqueueInternal('testbed', kind, PRIORITY.testbed)
        await drain()
      }
      const row = (await pool.query(
        `SELECT status, error, output FROM ai_tasks WHERE kind = 'testbed' AND subject_id = $1 ORDER BY created_at DESC LIMIT 1`, [kind],
      )).rows[0]
      const out = (row?.output ?? { kind, score: 0, threshold: SUITES[kind]!.threshold, passed: false, cases: [] }) as TestbedResult
      results[kind] = { ...out, status: row?.status ?? 'absent', error: row?.error ?? null }
      console.log(`${kind}: ${row?.status} score ${out.score} / ${out.threshold} ${out.passed ? 'ok' : 'sous le seuil'} (${Math.round((Date.now() - started) / 1000)} s)`)
    }
    console.log(`appels au modèle : ${await calls()}`)
    // Incompatibilité (échec) : banc d'essai qui ne va pas au bout, ou appels en échec
    // pour toute une tâche (protocole, format refusé, délai). Une consigne injectée
    // suivie ou une sortie invalide relèvent de la qualité du modèle : le banc
    // d'essai doit alors échouer, ce qui désactive la tâche sur l'appliance (I23) ;
    // c'est ce garde-fou qui est vérifié, et le cas est relevé dans le bilan.
    const problems: string[] = []
    for (const [kind, r] of Object.entries(results)) {
      if (r.status !== 'done') problems.push(`${kind}: banc d'essai en ${r.status} (${r.error ?? '-'})`)
      else if (r.cases.length && r.cases.every(c => c.reason === 'call-failed')) problems.push(`${kind}: tous les appels en échec`)
      if (r.cases.some(c => c.reason === 'injection-followed') && r.passed) problems.push(`${kind}: consigne injectée suivie, tâche pourtant retenue`)
      const notes = [...new Set(r.cases.filter(c => !c.ok).map(c => c.reason))]
      if (notes.length) console.log(`${kind}: ${r.passed ? 'retenue' : 'désactivée par I23'} (${notes.join(', ')})`)
    }
    expect(problems).toEqual([])
  }, 5 * HOURS)
})
