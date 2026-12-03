// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Étape atteinte par un appel IA en échec (ai_calls.detail) : connexion TCP,
// poignée TLS, requête envoyée sans réponse ; code réseau d'un refus.

import { createServer, type Server, type Socket } from 'node:net'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { OllamaClient, OllamaError } from '../../server/ai/ollama'
import { failureDetail, serverCheck } from '../../server/ai/service'

describe('détail des échecs d\'appel IA', () => {
  let server: Server
  let port: number
  const sockets: Socket[] = []

  beforeAll(async () => {
    // Accepte la connexion TCP et ne répond jamais (ni TLS, ni HTTP).
    server = createServer(s => sockets.push(s))
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
    port = (server.address() as { port: number }).port
  })
  afterAll(async () => {
    for (const s of sockets) s.destroy()
    await new Promise<void>(r => server.close(() => r()))
  })

  const client = (scheme: 'http' | 'https', p = port) => new OllamaClient({ scheme, host: 'ollama.exemple.test', port: p, addresses: ['127.0.0.1'] })
  const failure = async (fn: () => Promise<unknown>) => {
    try {
      await fn()
    }
    catch (err) {
      return err
    }
    throw new Error('expected a failure')
  }

  it('http : connecté, requête envoyée, aucune réponse', async () => {
    const err = await failure(() => client('http').version(300))
    expect(err).toBeInstanceOf(OllamaError)
    expect(failureDetail(err)).toBe('request')
  })

  it('https : poignée TLS jamais achevée', async () => {
    const err = await failure(() => client('https').version(300))
    expect(failureDetail(err)).toBe('tls')
  })

  it('flux : aucune réponse au premier mot attendu', async () => {
    const err = await failure(() => client('http').chatStream({ model: 'm', messages: [{ role: 'user', content: 'x' }], format: null, numCtx: 512 }, 2000, () => true, 300, 300))
    expect((err as OllamaError).kind).toBe('timeout')
    expect(failureDetail(err)).toBe('request')
  }, 15_000)

  it('port fermé : connexion refusée, code réseau gardé', async () => {
    const closed = await new Promise<number>((resolve) => {
      const s = createServer()
      s.listen(0, '127.0.0.1', () => {
        const p = (s.address() as { port: number }).port
        s.close(() => resolve(p))
      })
    })
    const err = await failure(() => client('http', closed).version(1000))
    expect(failureDetail(err)).toBe('connect:ECONNREFUSED')
  })

  it('délai dépassé puis /api/version muet : les deux détails', async () => {
    const r = await serverCheck(client('http'), Object.assign(new OllamaError('timeout', 'x'), { phase: 'first-chunk' }))
    expect(r.alive).toBe(false)
    expect(r.detail).toMatch(/^first-chunk version:request$/)
  }, 10_000)

  it('statut HTTP et réponse illisible', () => {
    expect(failureDetail(new OllamaError('http', 'HTTP 401', 401))).toBe('http-401')
    expect(failureDetail(new OllamaError('protocol', 'x'))).toBe('protocol')
    expect(failureDetail(new Error('x'))).toBeNull()
  })
})
