// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Boucle du service scanoria-ai (CLAUDE.md § 3.5) : configuration lue dans
// /run/scanoria-ai (copiée par scanoria-ai-setup prestart), découverte des
// modèles rafraîchie, une tâche à la fois, attente quand la file est vide ou
// que le disjoncteur est ouvert. Un changement de connecteur redémarre le
// service (helper), qui relit alors tout.

import { chmod, readFile, unlink } from 'node:fs/promises'
import { createServer, type Server } from 'node:https'
import { join } from 'node:path'
import type { Queryable } from '../utils/db'
import { loadAiSettings, loadEndpoint, type ActiveEndpoint } from './config'
import { OllamaClient, type OllamaTarget } from './ollama'
import { CONNECTION_TEST_KIND, runConnectionTest, type ConnectionTestDeps } from './connection-test'
import { RELAY_KEY } from './models'
import { fileTokenLookup, Relay, RELAY_CERT_FILE, RELAY_KEY_FILE, RELAY_SOCKET, relayHandler, type TokenLookup } from './relay'
import { AiService, PRIORITY, type OllamaLike } from './service'
import { runtimeTokenStore, type TokenStore } from './token'

export interface RuntimeOptions {
  db: Queryable
  runtimeDir: string
  idleMs?: number
  probeEveryMs?: number
  log?: (msg: string) => void
  /** Version du code en marche (VERSION, fixée au regroupement), rapportée par la découverte et le test de connexion. */
  version?: string | null
}

/** Cible du service (adresses épinglées, jeton, AC) ; le jeton est lu avec la seule clé copiée dans runtimeDir (ai-token.key). */
export async function targetFor(db: Queryable, endpoint: ActiveEndpoint, runtimeDir: string, tokens: TokenStore = runtimeTokenStore(runtimeDir)): Promise<OllamaTarget> {
  const verifyTls = endpoint.tls_verify !== false
  const caPem = verifyTls && endpoint.ca ? await readFile(join(runtimeDir, 'ca.pem'), 'utf8') : null
  let token: string | null = null
  if (endpoint.token) {
    const { tokenCredentialId } = await loadAiSettings(db)
    if (!tokenCredentialId) throw new Error('token configured but not stored')
    token = await tokens.read(db, tokenCredentialId)
  }
  return { scheme: endpoint.scheme, host: endpoint.host, port: endpoint.port, addresses: endpoint.addresses, token, caPem, verifyTls }
}

/** Client Ollama du service. */
export async function clientFor(db: Queryable, endpoint: ActiveEndpoint, runtimeDir: string, tokens: TokenStore = runtimeTokenStore(runtimeDir)): Promise<OllamaLike> {
  return new OllamaClient(await targetFor(db, endpoint, runtimeDir, tokens))
}

function cachedClient(opts: RuntimeOptions): (ep: ActiveEndpoint) => Promise<OllamaLike> {
  let cached: { at: number, client: OllamaLike } | undefined
  return async (ep) => {
    if (!cached || Date.now() - cached.at > 300_000) cached = { at: Date.now(), client: await clientFor(opts.db, ep, opts.runtimeDir) }
    return cached.client
  }
}

export function createService(opts: RuntimeOptions, client = cachedClient(opts)): AiService {
  return new AiService({
    version: opts.version ?? null,
    db: opts.db,
    loadEndpoint: () => loadEndpoint(join(opts.runtimeDir, 'ai.json')),
    clientFor: client,
    log: opts.log,
  })
}

/**
 * Relais IA des modules (0.7, contrat 31) : HTTPS sur le socket Unix
 * runtimeDir/relay.sock, certificat ai-relay.<nom> de l'AC interne copié par
 * scanoria-ai-setup prestart. Sans certificat, le relais n'est pas servi et
 * les modules K sont « skipped » (vérification préalable du runner).
 * Le disjoncteur et la découverte des modèles sont ceux de la file.
 */
export async function startRelay(opts: RuntimeOptions, service: AiService, client: (ep: ActiveEndpoint) => Promise<OllamaLike>, tokens: TokenLookup = fileTokenLookup()): Promise<Server | null> {
  const log = opts.log ?? (() => {})
  let cert: string, key: string
  try {
    cert = await readFile(join(opts.runtimeDir, RELAY_CERT_FILE), 'utf8')
    key = await readFile(join(opts.runtimeDir, RELAY_KEY_FILE), 'utf8')
  }
  catch {
    log('relay: no certificate, AI modules relay not served')
    return null
  }
  const relay = new Relay({
    db: opts.db,
    tokens,
    loadEndpoint: () => loadEndpoint(join(opts.runtimeDir, 'ai.json')),
    clientFor: client,
    circuit: service.circuit,
    gate: service.gate,
    selection: async () => (await service.latestProbe())?.selection ?? null,
    log,
  })
  const server = createServer({ cert, key, minVersion: 'TLSv1.2' }, relayHandler(relay, log))
  server.headersTimeout = 10_000
  server.requestTimeout = 360_000
  server.maxConnections = 32
  const path = join(opts.runtimeDir, RELAY_SOCKET)
  await unlink(path).catch(() => {})
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(path, () => resolve())
  })
  // Joignable par l'utilisateur du conteneur (65534) à travers le seul montage
  // du socket ; le répertoire runtimeDir reste 0700, inaccessible sur l'hôte.
  await chmod(path, 0o666)
  log(`relay: listening on ${path}`)
  return server
}

/**
 * « Tester Ollama maintenant » : une demande connection-test de la console,
 * servie hors de la file (une tâche longue en cours ne la retarde pas). Un
 * test réussi referme les disjoncteurs. Renvoie true si une demande a été
 * traitée.
 */
export async function connectionTestTick(
  opts: RuntimeOptions, service: AiService,
  build: (ep: ActiveEndpoint) => Promise<Pick<ConnectionTestDeps, 'target' | 'client'>> = async (ep) => {
    const target = await targetFor(opts.db, ep, opts.runtimeDir)
    return { target, client: new OllamaClient(target) }
  },
): Promise<boolean> {
  const { rows } = await opts.db.query<{ id: string }>(
    `UPDATE ai_tasks SET status = 'running', started_at = now(), attempts = attempts + 1
      WHERE id = (SELECT id FROM ai_tasks WHERE kind = $1 AND status = 'queued'
                   ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
      RETURNING id`, [CONNECTION_TEST_KIND])
  const id = rows[0]?.id
  if (!id) return false
  const finish = (status: 'done' | 'error' | 'skipped', output: unknown, error: string | null) => opts.db.query(
    `UPDATE ai_tasks SET status = $2, output = $3, error = $4, finished_at = now() WHERE id = $1`,
    [id, status, output === null ? null : JSON.stringify(output), error])
  try {
    const ep = await loadEndpoint(join(opts.runtimeDir, 'ai.json'))
    if (!ep.enabled) {
      await finish('skipped', { service_version: opts.version ?? null }, 'connector-disabled')
      return true
    }
    const { target, client } = await build(ep)
    const sel = (await service.latestProbe())?.selection
    const model = sel?.tasks[RELAY_KEY]?.model ?? Object.values(sel?.tasks ?? {}).find(c => c?.model)?.model ?? null
    const out = await runConnectionTest({ target, client, model, serviceVersion: opts.version ?? null })
    if (out.ok) service.connectionRestored()
    await finish('done', out, null)
    ;(opts.log ?? (() => {}))(`connection test: ${out.ok ? 'ok' : `failed at ${out.steps.find(s => s.status === 'fail')?.step ?? '?'}`}`)
  }
  catch (err) {
    await finish('error', { service_version: opts.version ?? null }, 'internal')
    ;(opts.log ?? (() => {}))(`connection test error: ${(err as Error).message}`)
  }
  return true
}

const sleep = (ms: number, signal: AbortSignal) => new Promise<void>((resolve) => {
  if (signal.aborted) return resolve()
  const t = setTimeout(resolve, ms)
  signal.addEventListener('abort', () => {
    clearTimeout(t)
    resolve()
  }, { once: true })
})

/** Boucle principale ; s'arrête proprement quand signal est levé. */
export async function runLoop(opts: RuntimeOptions, signal: AbortSignal): Promise<void> {
  const log = opts.log ?? ((m: string) => console.log(`[scanoria-ai] ${m}`))
  const client = cachedClient({ ...opts, log })
  const service = createService({ ...opts, log }, client)
  const relay = await startRelay({ ...opts, log }, service, client).catch((err: Error) => {
    log(`relay: cannot start: ${err.message}`)
    return null
  })
  const idle = opts.idleMs ?? 3000
  const probeEvery = opts.probeEveryMs ?? 600_000
  const recovered = await service.recover()
  if (recovered) log(`${recovered} interrupted task(s) queued again`)
  // Découverte au démarrage : la page Système › IA voit aussitôt la version du code en marche.
  if ((await loadEndpoint(join(opts.runtimeDir, 'ai.json'))).enabled) {
    await service.enqueueInternal('probe', 'connector', PRIORITY.probe).catch(err => log(`startup probe not queued: ${(err as Error).message}`))
  }
  // Tests de connexion demandés depuis la console, en parallèle de la file.
  const tests = (async () => {
    while (!signal.aborted) {
      const worked = await connectionTestTick({ ...opts, log }, service).catch((err: Error) => {
        log(`connection test loop: ${err.message}`)
        return false
      })
      if (!worked) await sleep(2000, signal)
    }
  })()
  let lastProbeCheck = 0
  while (!signal.aborted) {
    const endpoint = await loadEndpoint(join(opts.runtimeDir, 'ai.json'))
    if (endpoint.enabled && Date.now() - lastProbeCheck > probeEvery) {
      lastProbeCheck = Date.now()
      await service.ensureFreshProbe().catch(err => log(`probe scheduling failed: ${(err as Error).message}`))
    }
    let r
    try {
      r = await service.tick()
    }
    catch (err) {
      log(`queue error: ${(err as Error).message}`)
      r = { state: 'waiting' as const, ms: 10_000 }
    }
    if (r.state === 'idle') await sleep(endpoint.enabled ? idle : idle * 10, signal)
    else if (r.state === 'waiting') await sleep(Math.max(r.ms, 500), signal)
  }
  await tests
  if (relay) await new Promise<void>(resolve => relay.close(() => resolve()))
}
