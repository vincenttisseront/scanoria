// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// « Tester Ollama maintenant » (runConnectionTest) étape par étape, contre de
// vrais serveurs locaux : TLS autosigné (vérification refusée, AC fournie,
// vérification désactivée), poignée jamais terminée, port fermé, puis
// /api/version, /api/tags et génération simulés. Certificat généré à
// l'exécution ; aucun appel hors de la machine.

import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttps, type Server as HttpsServer } from 'node:https'
import { createServer as createNet, type AddressInfo, type Server as NetServer, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { runConnectionTest, tcpProbe, tlsProbe, type StepResult } from '../../server/ai/connection-test'
import { OllamaError, type OllamaTarget } from '../../server/ai/ollama'
import type { OllamaLike } from '../../server/ai/service'

const HOST = 'ollama.exemple.test'
const MODEL = 'qwen-test:14b'
let dir: string
let tls: HttpsServer
let tlsPort: number
let silent: NetServer
let silentPort: number
const sockets: Socket[] = []
let closedPort: number
let certPem: string

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'scanoria-conntest-'))
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', `/CN=${HOST}`, '-addext', `subjectAltName=DNS:${HOST}`,
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem'),
  ], { stdio: 'ignore' })
  certPem = readFileSync(join(dir, 'cert.pem'), 'utf8')
  tls = createHttps({ key: readFileSync(join(dir, 'key.pem')), cert: certPem }, (_req, res) => res.end('{}'))
  await new Promise<void>(resolve => tls.listen(0, '127.0.0.1', resolve))
  tlsPort = (tls.address() as AddressInfo).port
  // Accepte la connexion TCP sans jamais répondre : poignée TLS sans fin.
  silent = createNet(s => void sockets.push(s))
  await new Promise<void>(resolve => silent.listen(0, '127.0.0.1', resolve))
  silentPort = (silent.address() as AddressInfo).port
  // Port libéré aussitôt : connexion refusée.
  const tmp = createNet()
  await new Promise<void>(resolve => tmp.listen(0, '127.0.0.1', resolve))
  closedPort = (tmp.address() as AddressInfo).port
  await new Promise<void>(resolve => tmp.close(() => resolve()))
})

afterAll(async () => {
  for (const s of sockets) s.destroy()
  await new Promise<void>(resolve => tls.close(() => resolve()))
  await new Promise<void>(resolve => silent.close(() => resolve()))
  rmSync(dir, { recursive: true, force: true })
})

const target = (patch: Partial<OllamaTarget> = {}): OllamaTarget =>
  ({ scheme: 'https', host: HOST, port: tlsPort, addresses: ['127.0.0.1'], ...patch })

interface FakeOpts { version?: () => Promise<string>, tags?: () => Promise<{ name: string }[]>, stream?: boolean | (() => Promise<void>) }
function fakeClient(o: FakeOpts = {}): OllamaLike {
  const chatStream = async (_req: unknown, _t: number, onChunk: (c: string) => boolean) => {
    if (typeof o.stream === 'function') return await o.stream()
    onChunk('OK')
    return { content: 'OK' }
  }
  return {
    version: o.version ?? (async () => '0.12.3'),
    tags: o.tags ?? (async () => [{ name: MODEL }, { name: 'embed-test:latest' }]),
    ...(o.stream === false ? {} : { chatStream }),
  } as unknown as OllamaLike
}

const step = (steps: StepResult[], name: StepResult['step']) => steps.find(s => s.step === name)!

describe('sondes TCP et TLS', () => {
  it('TCP : joignable, refusé', async () => {
    await expect(tcpProbe('127.0.0.1', tlsPort, 2000)).resolves.toBeUndefined()
    await expect(tcpProbe('127.0.0.1', closedPort, 2000)).rejects.toMatchObject({ code: 'ECONNREFUSED' })
  })

  it('TLS : certificat autosigné refusé par défaut, accepté avec son AC ou sans vérification', async () => {
    await expect(tlsProbe(target(), '127.0.0.1', 5000)).rejects.toBeTruthy()
    const withCa = await tlsProbe(target({ caPem: certPem }), '127.0.0.1', 5000)
    expect(withCa).toMatchObject({ authorized: true, subject: HOST, authorization_error: null })
    expect(withCa.protocol).toMatch(/^TLSv1\.[23]$/)
    const unverified = await tlsProbe(target({ verifyTls: false }), '127.0.0.1', 5000)
    expect(unverified.authorized).toBe(false)
    expect(unverified.authorization_error).toBeTruthy()
    expect(unverified.valid_to).toBeTruthy()
  })

  it('TLS : poignée jamais terminée, délai dépassé', async () => {
    await expect(tlsProbe(target({ port: silentPort }), '127.0.0.1', 300)).rejects.toMatchObject({ code: 'TIMEOUT' })
  })
})

describe('runConnectionTest', () => {
  it('https vérifié avec l\'AC : toutes les étapes réussies, premier mot mesuré', async () => {
    const out = await runConnectionTest({
      target: target({ caPem: certPem }), client: fakeClient(), model: MODEL, serviceVersion: '1.1.9',
      now: () => new Date('2026-12-03T18:00:00Z'),
    })
    expect(out.ok).toBe(true)
    expect(out.steps.map(s => `${s.step}:${s.status}`)).toEqual(['addresses:ok', 'tcp:ok', 'tls:ok', 'version:ok', 'tags:ok', 'generation:ok'])
    expect(step(out.steps, 'tags').detail).toMatchObject({ models: 2, present: true })
    expect(typeof step(out.steps, 'generation').detail.first_word_ms).toBe('number')
    expect(out).toMatchObject({ service_version: '1.1.9', checked_at: '2026-12-03T18:00:00.000Z', target: { tls_verify: true, port: tlsPort } })
  })

  it('vérification désactivée : TLS en avertissement, test réussi quand même', async () => {
    const out = await runConnectionTest({ target: target({ verifyTls: false }), client: fakeClient(), model: MODEL, serviceVersion: null })
    expect(out.ok).toBe(true)
    expect(step(out.steps, 'tls')).toMatchObject({ status: 'warn', detail: { verified: false } })
    expect(out.target.tls_verify).toBe(false)
  })

  it('certificat refusé : échec à l\'étape TLS, suite non tentée', async () => {
    const out = await runConnectionTest({ target: target(), client: fakeClient(), model: MODEL, serviceVersion: null })
    expect(out.ok).toBe(false)
    expect(step(out.steps, 'tls')).toMatchObject({ status: 'fail', detail: { verified: true } })
    expect(String(step(out.steps, 'tls').detail.code)).toMatch(/^[A-Z][A-Z0-9_]+$/)
    for (const s of ['version', 'tags', 'generation'] as const) expect(step(out.steps, s).status).toBe('skipped')
  })

  it('poignée TLS sans fin : délai dépassé à l\'étape TLS', async () => {
    const out = await runConnectionTest({
      target: target({ port: silentPort, verifyTls: false }), client: fakeClient(), model: MODEL, serviceVersion: null, timeouts: { tls: 300 },
    })
    expect(step(out.steps, 'tls')).toMatchObject({ status: 'fail', detail: { code: 'TIMEOUT' } })
  })

  it('aucune adresse épinglée, ou port fermé : arrêt avant TLS', async () => {
    const none = await runConnectionTest({ target: target({ addresses: [] }), client: fakeClient(), model: MODEL, serviceVersion: null })
    expect(none.steps.map(s => s.status)).toEqual(['fail', 'skipped', 'skipped', 'skipped', 'skipped', 'skipped'])
    const closed = await runConnectionTest({ target: target({ port: closedPort }), client: fakeClient(), model: MODEL, serviceVersion: null })
    expect(step(closed.steps, 'tcp')).toMatchObject({ status: 'fail', detail: { code: 'ECONNREFUSED' } })
    expect(step(closed.steps, 'tls').status).toBe('skipped')
  })

  it('http : TLS sans objet ; /api/tags en échec arrête la génération', async () => {
    const out = await runConnectionTest({
      target: target({ scheme: 'http' }),
      client: fakeClient({ tags: async () => { throw new OllamaError('http', 'http 502', 502) } }),
      model: MODEL, serviceVersion: null,
    })
    expect(step(out.steps, 'tls')).toMatchObject({ status: 'skipped', detail: { reason: 'http' } })
    expect(step(out.steps, 'tags').status).toBe('fail')
    expect(step(out.steps, 'generation')).toMatchObject({ status: 'skipped', detail: { reason: null } })
    expect(out.ok).toBe(false)
  })

  it('/api/version en échec ; modèle absent ; génération non prise en charge ou en échec', async () => {
    const version = await runConnectionTest({
      target: target({ scheme: 'http' }), client: fakeClient({ version: async () => { throw new OllamaError('timeout', 'timeout') } }), model: MODEL, serviceVersion: null,
    })
    expect(step(version.steps, 'version').status).toBe('fail')

    const missing = await runConnectionTest({ target: target({ scheme: 'http' }), client: fakeClient(), model: 'autre:7b', serviceVersion: null })
    expect(step(missing.steps, 'tags')).toMatchObject({ status: 'warn', detail: { present: false } })
    expect(step(missing.steps, 'generation')).toMatchObject({ status: 'skipped', detail: { reason: 'no-model' } })

    const unsupported = await runConnectionTest({ target: target({ scheme: 'http' }), client: fakeClient({ stream: false }), model: MODEL, serviceVersion: null })
    expect(step(unsupported.steps, 'generation')).toMatchObject({ status: 'skipped', detail: { reason: 'unsupported' } })

    const failed = await runConnectionTest({
      target: target({ scheme: 'http' }), client: fakeClient({ stream: async () => { throw new OllamaError('timeout', 'timeout') } }),
      model: MODEL, serviceVersion: null, timeouts: { firstWord: 1000 },
    })
    expect(step(failed.steps, 'generation')).toMatchObject({ status: 'fail', detail: { first_word_ms: null, limit_s: 1 } })
    expect(failed.ok).toBe(false)
  })
})
