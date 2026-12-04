// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Où part la durée des appels IA : temps rendus par Ollama (ai_calls.timings)
// et diagnostic affiché dans Système › IA.

import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { OllamaClient, ollamaTimings } from '../../server/ai/ollama'
import { diagnoseThroughput, splitCall } from '../../server/ai/throughput'
import { startFakeOllama, type FakeOllama } from '../helpers/fake-ollama'

const MS = 1_000_000

describe('temps rendus par Ollama', () => {
  it('convertit les nanosecondes et ignore les valeurs absentes ou douteuses', () => {
    expect(ollamaTimings({ load_duration: 15_000 * MS, prompt_eval_duration: 400 * MS, prompt_eval_count: 575, eval_duration: 4700 * MS, eval_count: 223, total_duration: 20_100 * MS }, 18_900))
      .toEqual({ first_ms: 18_900, load_ms: 15_000, prompt_ms: 400, prompt_tokens: 575, eval_ms: 4700, eval_tokens: 223, server_ms: 20_100 })
    expect(ollamaTimings({ load_duration: -1, eval_count: 1.5, prompt_eval_duration: 'x' })).toBeNull()
    expect(ollamaTimings(null)).toBeNull()
  })

  describe('client', () => {
    let fake: FakeOllama
    beforeAll(async () => {
      fake = await startFakeOllama()
    })
    afterAll(async () => {
      await fake.close()
    })
    const client = () => new OllamaClient({ scheme: 'http', host: 'ollama.exemple.test', port: fake.port, addresses: ['127.0.0.1'], token: null })
    const ask = { model: 'qwen-test:14b', messages: [{ role: 'user' as const, content: 'Bonjour' }], format: null, numCtx: 4096 }

    it('rend les temps d’une réponse complète', async () => {
      const r = await client().chat({ ...ask, messages: [{ role: 'user', content: '<data-00>\n{"rule_id":"r","title":"t"}\n</data-00>' }], format: { type: 'object', required: ['summary', 'blocking', 'actions'] } }, 5000)
      expect(r.timings).toMatchObject({ load_ms: 2, prompt_ms: 6, prompt_tokens: 12, eval_ms: 8, eval_tokens: 5, server_ms: 20 })
      expect(r.timings).not.toHaveProperty('first_ms')
    })

    it('rend les temps d’une réponse en flux, avec l’attente du premier morceau', async () => {
      const r = await client().chatStream(ask, 5000, () => true)
      expect(r.timings).toMatchObject({ load_ms: 2, prompt_ms: 6, eval_ms: 8 })
      expect(r.timings!.first_ms).toBeGreaterThanOrEqual(0)
      expect(r.timings!.first_ms).toBeLessThanOrEqual(r.durationMs)
    })
  })
})

describe('diagnostic du débit', () => {
  const call = (load: number, prompt: number, evalMs: number, first?: number) => ({
    duration_ms: (first ?? load + prompt) + evalMs,
    timings: { load_ms: load, prompt_ms: prompt, prompt_tokens: 600, eval_ms: evalMs, eval_tokens: 220, ...(first !== undefined ? { first_ms: first } : {}) },
  })

  it('attend quelques appels avant de conclure, et ignore les appels sans génération', () => {
    expect(diagnoseThroughput([call(100, 100, 100), call(100, 100, 100)])).toBeNull()
    expect(diagnoseThroughput([{ duration_ms: 50, timings: { load_ms: 1, prompt_ms: 2 } }, call(1, 1, 1), call(1, 1, 1)])).toBeNull()
    expect(splitCall(10, null)).toBeNull()
  })

  it('serveur rapide : rien à signaler', () => {
    const d = diagnoseThroughput([call(50, 300, 4700, 400), call(60, 300, 4700, 420), call(40, 280, 4600, 380)])!
    expect(d.cause).toBe('ok')
    expect(d.calls).toBe(3)
    expect(Math.round(d.eval_tps!)).toBe(47)
  })

  it('cas du journal de Vincent : la prise en charge par Ollama domine (autre client ou rechargement)', () => {
    const d = diagnoseThroughput([call(4000, 500, 4700, 4900), call(15_800, 500, 4700, 16_600), call(18_100, 500, 4800, 18_900)])!
    expect(d.cause).toBe('server-wait')
    expect(d.first_ms).toBe(16_600)
    expect(d.wait_ms).toBe(15_800)
    expect(d.outside_ms).toBe(300)
  })

  it('attente avant Ollama : proxy ou réseau', () => {
    const d = diagnoseThroughput([call(50, 300, 4700, 12_000), call(50, 300, 4700, 15_000), call(50, 300, 4700, 9000)])!
    expect(d.cause).toBe('outside')
    expect(d.outside_ms).toBe(11_650)
  })

  it('sans attente mesurée par Scanoria : durée totale moins le temps compté par Ollama', () => {
    const r = { duration_ms: 20_000, timings: { load_ms: 100, prompt_ms: 200, eval_ms: 4000, server_ms: 4400 } }
    expect(splitCall(r.duration_ms, r.timings)).toMatchObject({ outside: 15_600, wait: 100 })
  })

  it('lecture de l’invite lente', () => {
    const d = diagnoseThroughput([call(50, 9000, 2000, 9100), call(50, 8000, 2000, 8100), call(50, 10_000, 2000, 10_100)])!
    expect(d.cause).toBe('prompt')
    expect(Math.round(d.prompt_tps!)).toBe(67)
  })

  it('génération lente', () => {
    const d = diagnoseThroughput([call(50, 300, 120_000, 400), call(50, 300, 110_000, 400), call(50, 300, 130_000, 400)])!
    expect(d.cause).toBe('generation')
  })
})
