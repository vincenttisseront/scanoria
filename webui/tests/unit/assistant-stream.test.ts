// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) : client Ollama en flux (NDJSON) contre un serveur local de test.
// Texte visible cumulé (raisonnement caché), annulation, flux coupé ou sans
// fin, ligne invalide, erreur HTTP, silence trop long : jamais une réponse
// incomplète présentée comme finale.

import { createServer, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { OllamaClient, OllamaError } from '../../server/ai/ollama'

type Script = (res: ServerResponse) => void
let script: Script = res => res.end()
let server: Server
let client: OllamaClient
let lastBody = ''

const line = (content: string, done = false) => `${JSON.stringify({ message: { role: 'assistant', content }, done })}\n`

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => {
      body += c.toString('utf8')
    })
    req.on('end', () => {
      lastBody = body
      script(res)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  client = new OllamaClient({ scheme: 'http', host: 'ollama.exemple.test', port, addresses: ['127.0.0.1'] })
})

afterAll(async () => {
  server.closeAllConnections()
  await new Promise(resolve => server.close(resolve))
})

const req = { model: 'm', messages: [{ role: 'user' as const, content: 'q' }], format: null, numCtx: 4096 }

describe('chatStream', () => {
  it('texte visible cumulé, raisonnement caché, réponse complète sans raisonnement', async () => {
    script = (res) => {
      res.writeHead(200, { 'content-type': 'application/x-ndjson' })
      res.write(line('<thi'))
      res.write(line('nk>plan</think>Bon'))
      res.write(line('jour [1]'))
      // Une ligne en deux morceaux de transport.
      const last = line('', true)
      res.write(last.slice(0, 5))
      setTimeout(() => res.end(last.slice(5)), 5)
    }
    const seen: string[] = []
    const r = await client.chatStream(req, 5000, (v) => {
      seen.push(v)
      return true
    })
    expect(r.content).toBe('Bonjour [1]')
    expect(seen).toEqual(['', 'Bon', 'Bonjour [1]'])
    const body = JSON.parse(lastBody) as Record<string, unknown>
    expect(body.stream).toBe(true)
    expect(body).not.toHaveProperty('tools')
    expect(body).not.toHaveProperty('format')
  })

  it('annulation : onText rend false, la requête est interrompue', async () => {
    script = (res) => {
      res.writeHead(200)
      res.write(line('a'))
      res.write(line('b'))
    }
    await expect(client.chatStream(req, 5000, () => false)).rejects.toMatchObject({ kind: 'cancelled' })
    // Erreur interne (base…) : remontée telle quelle, jamais prise pour une annulation.
    const err = await client.chatStream(req, 5000, () => {
      throw new Error('boom')
    }).catch((e: unknown) => e)
    expect(err).not.toBeInstanceOf(OllamaError)
    expect((err as Error).message).toBe('boom')
  })

  it('flux terminé sans « done », coupé, ligne invalide, erreur dans le flux, HTTP 500', async () => {
    const cases: [Script, string][] = [
      [(res) => {
        res.writeHead(200)
        res.end(line('début'))
      }, 'protocol'],
      [(res) => {
        res.writeHead(200)
        res.write(line('début'))
        setTimeout(() => res.socket?.destroy(), 5)
      }, 'network'],
      [(res) => {
        res.writeHead(200)
        res.end('pas du json\n')
      }, 'protocol'],
      [(res) => {
        res.writeHead(200)
        res.end(`${JSON.stringify({ error: 'model not found' })}\n`)
      }, 'http'],
      [(res) => {
        res.writeHead(500)
        res.end('{}')
      }, 'http'],
    ]
    for (const [s, kind] of cases) {
      script = s
      const err = await client.chatStream(req, 5000, () => true).catch((e: unknown) => e)
      expect(err).toBeInstanceOf(OllamaError)
      expect((err as OllamaError).kind).toBe(kind)
    }
  })

  it('silence trop long et délai total', async () => {
    script = (res) => {
      res.writeHead(200)
      res.write(line('a'))
    }
    await expect(client.chatStream(req, 5000, () => true, 50)).rejects.toMatchObject({ kind: 'timeout' })
    script = (res) => {
      res.writeHead(200)
      const t = setInterval(() => res.write(line('a')), 10)
      res.on('close', () => clearInterval(t))
    }
    await expect(client.chatStream(req, 80, () => true, 1000)).rejects.toMatchObject({ kind: 'timeout' })
  })
})
