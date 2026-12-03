// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Serveur Ollama lent et modèles à raisonnement, quel que soit le modèle :
// une réponse lue en flux aboutit tant que le serveur écrit (même au-delà du
// délai d'inactivité cumulé), un serveur muet est abandonné, et « think: false »
// n'est envoyé qu'à un modèle qui déclare la capacité « thinking ».

import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { modelInfo, selectModels, thinkOff } from '../../server/ai/models'
import { OllamaClient, OllamaError } from '../../server/ai/ollama'

type Step = { waitMs: number, line: Record<string, unknown> }
let server: Server
let port = 0
let script: Step[] = []
const bodies: Record<string, unknown>[] = []

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      // Taille du modèle chargé (/api/ps), lue avant le chat : aucun modèle chargé.
      if (req.method === 'GET' && req.url === '/api/ps') {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end('{"models":[]}')
      }
      bodies.push(JSON.parse(body) as Record<string, unknown>)
      res.writeHead(200, { 'content-type': 'application/x-ndjson' })
      const steps = [...script]
      const next = () => {
        const s = steps.shift()
        if (!s) return res.end()
        setTimeout(() => {
          if (res.destroyed) return
          res.write(`${JSON.stringify(s.line)}\n`)
          next()
        }, s.waitMs)
      }
      next()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  port = (server.address() as AddressInfo).port
})
afterAll(async () => {
  await new Promise(resolve => server.close(resolve))
})

const client = () => new OllamaClient({ scheme: 'http', host: 'ollama.exemple.test', port, addresses: ['127.0.0.1'], token: null })
const req = { model: 'm', messages: [{ role: 'user' as const, content: 'x' }], format: null, numCtx: 4096 }
const piece = (content: string, extra: Record<string, unknown> = {}) => ({ message: { role: 'assistant', content, ...extra }, done: false })

describe('serveur Ollama lent (relais IA)', () => {
  it('attend un modèle qui écrit encore, raisonnement compris, et rend la seule réponse', async () => {
    // 5 morceaux espacés de 60 ms : 300 ms au total, pour un délai entre morceaux de 150 ms.
    script = [
      { waitMs: 60, line: piece('', { thinking: 'je réfléchis' }) },
      { waitMs: 60, line: piece('<think>encore</think>') },
      { waitMs: 60, line: piece('{"ok":') },
      { waitMs: 60, line: piece('true}') },
      { waitMs: 60, line: { message: { role: 'assistant', content: '' }, done: true } },
    ]
    const r = await client().chat({ ...req, format: 'json' }, 5000, { firstMs: 150, betweenMs: 150 })
    expect(r.content).toBe('{"ok":true}')
    const sent = bodies.at(-1)!
    expect(sent.stream).toBe(true)
    expect(sent.format).toBe('json')
    expect((sent.options as { temperature: number }).temperature).toBe(0.1)
    expect('think' in sent).toBe(false)
    expect('tools' in sent).toBe(false)
  })

  it('abandonne un serveur muet : avant le premier morceau, puis entre deux', async () => {
    script = [{ waitMs: 400, line: piece('tard') }]
    await expect(client().chat(req, 5000, { firstMs: 100, betweenMs: 1000 })).rejects.toMatchObject({ kind: 'timeout' })
    script = [{ waitMs: 10, line: piece('début') }, { waitMs: 400, line: piece('tard') }]
    await expect(client().chat(req, 5000, { firstMs: 1000, betweenMs: 100 })).rejects.toMatchObject({ kind: 'timeout' })
  })

  it('borne toujours la durée totale, même si le modèle écrit sans fin', async () => {
    script = Array.from({ length: 50 }, () => ({ waitMs: 20, line: piece('a') }))
    const err = await client().chat(req, 200, { firstMs: 150, betweenMs: 150 }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(OllamaError)
    expect((err as OllamaError).kind).toBe('timeout')
  })

  it('un flux qui se termine sans « done » est une réponse incomplète', async () => {
    script = [{ waitMs: 5, line: piece('moitié') }]
    await expect(client().chat(req, 5000, { firstMs: 500, betweenMs: 500 })).rejects.toMatchObject({ kind: 'protocol' })
  })
})

describe('raisonnement coupé seulement quand le modèle le déclare', () => {
  const show = (capabilities: string[]) => ({ capabilities, details: { parameter_size: '14B' }, model_info: { 'x.context_length': 32768 } })

  it('retient la capacité « thinking » dans le modèle choisi', () => {
    const models = [modelInfo('raisonne:14b', 'a'.repeat(64), show(['completion', 'thinking']))]
    const choice = selectModels(models, ['explain'], {}).tasks.explain!
    expect(choice.thinking).toBe(true)
    expect(thinkOff(choice)).toEqual({ think: false })
  })

  it('n\'envoie rien de plus à un modèle sans cette capacité', () => {
    const models = [modelInfo('simple:14b', 'b'.repeat(64), show(['completion', 'tools']))]
    const choice = selectModels(models, ['explain'], {}).tasks.explain!
    expect('thinking' in choice).toBe(false)
    expect(thinkOff(choice)).toEqual({})
  })

  it('transmet « think: false » à Ollama, en flux comme en réponse complète', async () => {
    script = [{ waitMs: 5, line: { message: { role: 'assistant', content: 'ok' }, done: true } }]
    await client().chat({ ...req, think: false }, 5000, { firstMs: 500, betweenMs: 500 })
    expect(bodies.at(-1)!.think).toBe(false)
    // Réponse complète : le faux serveur rend une seule ligne JSON, lue comme telle.
    expect((await client().chat({ ...req, think: false }, 5000)).content).toBe('ok')
    expect(bodies.at(-1)!.think).toBe(false)
    expect(bodies.at(-1)!.stream).toBe(false)
  })
})
