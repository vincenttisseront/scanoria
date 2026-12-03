// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// « Tester Ollama maintenant » (page Système › IA) : vérification pas à pas
// de la connexion du service scanoria-ai au serveur Ollama, depuis le service
// lui-même (seul autorisé par nftables à joindre le serveur ; la console ne
// l'appelle jamais, § 3.5). Lancée hors de la file : une tâche longue en cours
// ou un disjoncteur ouvert ne la retardent pas, et elle ne touche ni au
// disjoncteur ni au guichet.
//
// Étapes, arrêtées au premier échec (les suivantes sont « skipped ») :
//   addresses   adresses épinglées par le helper (aucune résolution ici) ;
//   tcp         connexion TCP à chaque adresse (refusée, perdue, joignable) ;
//   tls         poignée TLS (https) : protocole, certificat, vérification ;
//   version     GET /api/version ;
//   tags        GET /api/tags, modèle retenu présent ou non ;
//   generation  /api/chat minimal (quelques mots) : délai du premier mot.
// Rien du code analysé n'est envoyé : l'invite est fixe.

import { connect as netConnect, isIP } from 'node:net'
import { connect as tlsConnect, rootCertificates, type PeerCertificate } from 'node:tls'
import type { OllamaTarget } from './ollama'
import type { OllamaLike } from './service'
import { failureDetail } from './service'

export const CONNECTION_TEST_KIND = 'connection-test'
/** Délais de chaque étape (ms). La génération attend le premier mot 3 min au plus. */
export const CONNECTION_TEST_TIMEOUTS = { tcp: 5000, tls: 10_000, version: 10_000, tags: 15_000, firstWord: 180_000, generation: 240_000 } as const

export type StepName = 'addresses' | 'tcp' | 'tls' | 'version' | 'tags' | 'generation'
export interface StepResult {
  step: StepName
  status: 'ok' | 'fail' | 'skipped' | 'warn'
  ms: number | null
  /** Codes et valeurs courts, traduits par la console ; jamais de contenu. */
  detail: Record<string, string | number | boolean | null>
}

export interface ConnectionTestOutput {
  ok: boolean
  /** Version du service scanoria-ai qui a fait le test (code réellement en marche). */
  service_version: string | null
  target: { scheme: string, host: string, port: number, addresses: string[], tls_verify: boolean }
  model: string | null
  steps: StepResult[]
  checked_at: string
}

type Timed<T> = { ok: true, ms: number, value: T } | { ok: false, ms: number, error: unknown }
async function timed<T>(fn: () => Promise<T>): Promise<Timed<T>> {
  const started = Date.now()
  try {
    const value = await fn()
    return { ok: true, ms: Date.now() - started, value }
  }
  catch (error) {
    return { ok: false, ms: Date.now() - started, error }
  }
}

const errCode = (e: unknown): string => {
  const c = (e as { code?: unknown } | null)?.code
  if (typeof c === 'string' && /^[A-Z][A-Z0-9_]{1,60}$/.test(c)) return c
  return e instanceof Error && e.message === 'timeout' ? 'TIMEOUT' : 'ERROR'
}

/** Connexion TCP seule : joignable, refusée (rejet), ou perdue (aucune réponse). */
export function tcpProbe(address: string, port: number, timeoutMs: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const s = netConnect({ host: address, port, family: isIP(address) || undefined })
    const t = setTimeout(() => {
      s.destroy()
      reject(Object.assign(new Error('timeout'), { code: 'TIMEOUT' }))
    }, timeoutMs)
    s.once('connect', () => {
      clearTimeout(t)
      s.destroy()
      resolve()
    })
    s.once('error', (e) => {
      clearTimeout(t)
      s.destroy()
      reject(e)
    })
  })
}

interface TlsInfo { protocol: string | null, authorized: boolean, authorization_error: string | null, subject: string | null, valid_to: string | null }

/** Poignée TLS seule, avec la même politique de vérification que les appels. */
export function tlsProbe(target: OllamaTarget, address: string, timeoutMs: number): Promise<TlsInfo> {
  const verify = target.verifyTls !== false
  return new Promise((resolve, reject) => {
    const s = tlsConnect({
      host: address, port: target.port, servername: isIP(target.host) ? undefined : target.host,
      ca: verify && target.caPem ? [...rootCertificates, target.caPem] : undefined,
      rejectUnauthorized: verify, minVersion: 'TLSv1.2',
    })
    const t = setTimeout(() => {
      s.destroy()
      reject(Object.assign(new Error('timeout'), { code: 'TIMEOUT' }))
    }, timeoutMs)
    s.once('secureConnect', () => {
      clearTimeout(t)
      const cert = s.getPeerCertificate() as PeerCertificate | undefined
      const cn = cert?.subject?.CN
      const info: TlsInfo = {
        protocol: s.getProtocol() ?? null,
        authorized: s.authorized,
        authorization_error: s.authorizationError ? String(s.authorizationError).slice(0, 80) : null,
        subject: typeof cn === 'string' ? cn.slice(0, 120) : null,
        valid_to: typeof cert?.valid_to === 'string' ? cert.valid_to.slice(0, 40) : null,
      }
      s.destroy()
      resolve(info)
    })
    s.once('error', (e) => {
      clearTimeout(t)
      s.destroy()
      reject(e)
    })
  })
}

export interface ConnectionTestDeps {
  target: OllamaTarget
  client: OllamaLike
  /** Modèle de rédaction retenu par la dernière découverte, ou null. */
  model: string | null
  serviceVersion: string | null
  timeouts?: Partial<Record<keyof typeof CONNECTION_TEST_TIMEOUTS, number>>
  now?: () => Date
}

export async function runConnectionTest(deps: ConnectionTestDeps): Promise<ConnectionTestOutput> {
  const to = { ...CONNECTION_TEST_TIMEOUTS, ...deps.timeouts }
  const t = deps.target
  const steps: StepResult[] = []
  let failed: boolean
  const skip = (step: StepName) => steps.push({ step, status: 'skipped', ms: null, detail: {} })

  steps.push({ step: 'addresses', status: t.addresses.length ? 'ok' : 'fail', ms: null, detail: { addresses: t.addresses.join(', ') || null } })
  failed = t.addresses.length === 0

  // TCP : chaque adresse épinglée ; la première joignable sert à la suite.
  let reachable: string | null = null
  if (failed) skip('tcp')
  else {
    const per: string[] = []
    let ms: number | null = null
    let firstErr: string | null = null
    for (const a of t.addresses.slice(0, 8)) {
      const r = await timed(() => tcpProbe(a, t.port, to.tcp))
      per.push(`${a}=${r.ok ? `ok ${r.ms} ms` : errCode(r.error)}`)
      if (r.ok && !reachable) {
        reachable = a
        ms = r.ms
      }
      if (!r.ok && !firstErr) firstErr = errCode(r.error)
    }
    steps.push({ step: 'tcp', status: reachable ? 'ok' : 'fail', ms, detail: { port: t.port, results: per.join('; '), code: reachable ? null : firstErr } })
    failed = !reachable
  }

  if (t.scheme !== 'https') steps.push({ step: 'tls', status: 'skipped', ms: null, detail: { reason: 'http' } })
  else if (failed) skip('tls')
  else {
    const r = await timed(() => tlsProbe(t, reachable!, to.tls))
    if (r.ok) {
      steps.push({
        step: 'tls', status: t.verifyTls === false ? 'warn' : 'ok', ms: r.ms,
        detail: { verified: t.verifyTls !== false, ...r.value },
      })
    }
    else {
      steps.push({ step: 'tls', status: 'fail', ms: r.ms, detail: { code: errCode(r.error), verified: t.verifyTls !== false } })
      failed = true
    }
  }

  if (failed) skip('version')
  else {
    const r = await timed(() => deps.client.version(to.version))
    steps.push(r.ok
      ? { step: 'version', status: 'ok', ms: r.ms, detail: { version: r.value } }
      : { step: 'version', status: 'fail', ms: r.ms, detail: { code: failureDetail(r.error) } })
    failed = !r.ok
  }

  let modelPresent = false
  if (failed) skip('tags')
  else {
    const r = await timed(() => deps.client.tags(to.tags))
    if (r.ok) {
      modelPresent = !!deps.model && r.value.some(m => m.name === deps.model)
      steps.push({
        step: 'tags', status: deps.model && !modelPresent ? 'warn' : 'ok', ms: r.ms,
        detail: { models: r.value.length, model: deps.model, present: deps.model ? modelPresent : null },
      })
    }
    else {
      steps.push({ step: 'tags', status: 'fail', ms: r.ms, detail: { code: failureDetail(r.error) } })
      failed = true
    }
  }

  if (failed || !deps.model || !modelPresent || !deps.client.chatStream) {
    steps.push({ step: 'generation', status: 'skipped', ms: null, detail: { reason: failed ? null : !deps.model || !modelPresent ? 'no-model' : 'unsupported' } })
  }
  else {
    const started = Date.now()
    let first: number | null = null
    const r = await timed(() => deps.client.chatStream!({
      model: deps.model!, messages: [{ role: 'user', content: 'Reply with the single word OK.' }],
      format: null, numCtx: 512, maxTokens: 8, temperature: 0, think: false,
    }, to.generation, () => {
      if (first === null) first = Date.now() - started
      return true
    }, to.firstWord, to.firstWord))
    steps.push(r.ok
      ? { step: 'generation', status: 'ok', ms: r.ms, detail: { first_word_ms: first } }
      : { step: 'generation', status: 'fail', ms: r.ms, detail: { code: failureDetail(r.error), first_word_ms: first, limit_s: Math.round(to.firstWord / 1000) } })
    failed = !r.ok
  }

  return {
    ok: !failed,
    service_version: deps.serviceVersion,
    target: { scheme: t.scheme, host: t.host, port: t.port, addresses: t.addresses, tls_verify: t.verifyTls !== false },
    model: deps.model,
    steps,
    checked_at: (deps.now?.() ?? new Date()).toISOString(),
  }
}
