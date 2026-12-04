// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Client de l'API HTTP d'Ollama (/api/version, /api/tags, /api/show,
// /api/chat, /api/embed), utilisé seulement par le service scanoria-ai (CLAUDE.md § 3.5).
// La connexion part toujours vers une adresse épinglée par le helper : le nom
// n'est jamais résolu ici (pas de rebond DNS), il ne sert qu'à l'en-tête Host
// et au nom TLS. Le corps d'une requête de chat est construit champ par
// champ : jamais d'outil (« tools ») ; le flux ne sert qu'à l'assistant (I21).

import http from 'node:http'
import https from 'node:https'
import { rootCertificates } from 'node:tls'
import { isIP } from 'node:net'
import type { LookupFunction } from 'node:net'

export interface OllamaTarget {
  scheme: 'https' | 'http'
  host: string
  port: number
  addresses: string[]
  token?: string | null
  caPem?: string | null
  /** false : certificat du serveur accepté sans vérification (autosigné). Absent : vérifié. */
  verifyTls?: boolean
}

/**
 * Étape atteinte par une requête au moment de l'échec : connexion TCP jamais
 * établie (paquets perdus : pare-feu, routage, serveur éteint), poignée TLS,
 * requête envoyée sans en-têtes de réponse, réponse sans premier morceau, ou
 * flux interrompu. Journalisée avec l'appel (ai_calls.detail), jamais le contenu.
 */
export type OllamaPhase = 'connect' | 'tls' | 'request' | 'first-chunk' | 'stream'

/** Lecture de /api/ps gardée ce temps-là (ms). */
const PS_CACHE_MS = 30_000
/** En dessous, la taille du modèle chargé n'est pas reprise (valeur aberrante). */
const MIN_REUSED_CTX = 2048

export class OllamaError extends Error {
  /** Étape atteinte ; code système d'une erreur réseau (ECONNREFUSED…). */
  public phase?: OllamaPhase
  public code?: string
  constructor(public readonly kind: 'timeout' | 'network' | 'http' | 'protocol' | 'cancelled', message: string, public readonly status?: number) {
    super(message)
    this.name = 'OllamaError'
  }
}

/** Suit l'étape d'une requête : connexion, TLS, envoi, réponse. */
function trackPhase(req: http.ClientRequest, secure: boolean): { get: () => OllamaPhase, set: (p: OllamaPhase) => void } {
  let phase: OllamaPhase = 'connect'
  req.on('socket', (socket) => {
    const connected = () => {
      if (phase === 'connect') phase = secure ? 'tls' : 'request'
    }
    if (secure) {
      socket.once('connect', connected)
      socket.once('secureConnect', () => {
        if (phase === 'connect' || phase === 'tls') phase = 'request'
      })
    }
    else socket.once('connect', connected)
  })
  return {
    get: () => phase,
    set: (p) => {
      phase = p
    },
  }
}

const NET_CODE_RE = /^E[A-Z0-9_]{2,40}$/

/** Erreur annotée de l'étape atteinte et du code système éventuel. */
function annotate(err: OllamaError, phase: OllamaPhase, cause?: unknown): OllamaError {
  err.phase = phase
  const code = (cause as { code?: unknown } | undefined)?.code
  if (typeof code === 'string' && (NET_CODE_RE.test(code) || /^[A-Z_]{3,60}$/.test(code))) err.code = code.slice(0, 60)
  return err
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant'
  content: string
}

export interface ChatRequest {
  model: string
  messages: ChatMessage[]
  /** Schéma JSON imposé, « json » (JSON libre) ou null (texte, relais IA de la 0.7). */
  format: Record<string, unknown> | 'json' | null
  numCtx: number
  temperature?: number
  /** Longueur maximale de la réponse en jetons (relais IA, max_tokens) ; absent : défaut d'Ollama. */
  maxTokens?: number
  /**
   * false : demande à Ollama de ne pas produire de raisonnement (« think: false »).
   * À ne poser que pour un modèle qui déclare la capacité « thinking » : les autres
   * ne reçoivent jamais ce champ (l'appliance ne dépend d'aucun modèle).
   */
  think?: false
}

/**
 * Délais d'inactivité d'une réponse lue en flux : attente du premier morceau
 * (chargement du modèle, lecture de l'invite), puis entre deux morceaux.
 */
export interface IdleTimeouts {
  firstMs: number
  betweenMs: number
}

/**
 * Temps d'un appel, tels qu'Ollama les rend avec sa réponse (load_duration,
 * prompt_eval_*, eval_*, total_duration, en nanosecondes, convertis en ms), et
 * l'attente du premier morceau mesurée par Scanoria (réponse en flux). Ils
 * disent où part la durée d'un appel : load_ms couvre l'attente de prise en
 * charge par Ollama (autre demande en cours, OLLAMA_NUM_PARALLEL) et le
 * chargement du modèle ; prompt_ms la lecture de l'invite ; eval_ms la
 * génération. Jamais de contenu. Champs absents si le serveur ne les donne pas.
 */
export interface CallTimings {
  first_ms?: number
  load_ms?: number
  prompt_ms?: number
  prompt_tokens?: number
  eval_ms?: number
  eval_tokens?: number
  server_ms?: number
}

export interface ChatResult {
  content: string
  bytesSent: number
  durationMs: number
  timings?: CallTimings
}

export interface EmbedResult {
  embeddings: number[][]
  bytesSent: number
  durationMs: number
  timings?: CallTimings
}

/** Statistiques finales d'une réponse Ollama (nanosecondes → ms) ; null si aucune n'est lisible. */
export function ollamaTimings(j: unknown, firstMs?: number): CallTimings | null {
  const o = (j && typeof j === 'object' ? j : {}) as Record<string, unknown>
  const ns = (v: unknown) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v < 1e16 ? Math.round(v / 1e6) : undefined
  const n = (v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v < 1e9 ? v : undefined
  const values: [keyof CallTimings, number | undefined][] = [
    ['first_ms', firstMs !== undefined && Number.isFinite(firstMs) && firstMs >= 0 ? Math.round(firstMs) : undefined],
    ['load_ms', ns(o.load_duration)],
    ['prompt_ms', ns(o.prompt_eval_duration)],
    ['prompt_tokens', n(o.prompt_eval_count)],
    ['eval_ms', ns(o.eval_duration)],
    ['eval_tokens', n(o.eval_count)],
    ['server_ms', ns(o.total_duration)],
  ]
  const t: CallTimings = Object.fromEntries(values.filter(([, v]) => v !== undefined))
  return Object.keys(t).length ? t : null
}

const MAX_RESPONSE = 4 * 1024 * 1024
/** Bornes d'un vecteur (ai_embeddings.vector, migration 009). */
export const EMBED_MIN_DIMS = 8
export const EMBED_MAX_DIMS = 8192
// 16 vecteurs de 8192 dimensions tiennent dans MAX_RESPONSE.
export const EMBED_MAX_INPUTS = 16

/** Vecteurs d'une réponse /api/embed : un par entrée, mêmes dimensions, nombres finis. */
/**
 * Retire les blocs de raisonnement `<think>…</think>` que certains modèles (Qwen3,
 * DeepSeek-R1…) placent dans leur réponse : l'appliance ne dépend d'aucun modèle,
 * et ni les tâches de la console ni les outils du relais ne savent les lire.
 * Un bloc non refermé est laissé tel quel (rien n'est deviné).
 */
export function stripReasoning(content: string): string {
  if (!content.includes('<think>')) return content
  return content.replace(/<think>[\s\S]*?<\/think>\s*/gi, '')
}

/**
 * Texte visible d'une réponse en cours (I21) : blocs de raisonnement fermés
 * retirés, et tout ce qui suit un <think> encore ouvert caché tant qu'il ne
 * s'est pas refermé. Un début de balise en fin de morceau (« <th ») est
 * retenu aussi, pour ne jamais afficher un fragment de raisonnement.
 */
export function visibleText(raw: string): string {
  let s = stripReasoning(raw)
  const open = s.search(/<think>/i)
  if (open >= 0) s = s.slice(0, open)
  const partial = /<\/?t?h?i?n?k?$/i.exec(s)
  if (partial && partial[0].length > 0 && '<think>'.startsWith(partial[0].toLowerCase())) s = s.slice(0, partial.index)
  return s
}

export function parseEmbeddings(json: unknown, expected: number): number[][] {
  const list = (json as { embeddings?: unknown })?.embeddings
  if (!Array.isArray(list) || list.length !== expected) throw new OllamaError('protocol', 'invalid embeddings')
  const dims = Array.isArray(list[0]) ? list[0].length : 0
  if (dims < EMBED_MIN_DIMS || dims > EMBED_MAX_DIMS) throw new OllamaError('protocol', 'invalid embedding size')
  for (const v of list) {
    if (!Array.isArray(v) || v.length !== dims || !v.every(x => typeof x === 'number' && Number.isFinite(x))) {
      throw new OllamaError('protocol', 'invalid embedding vector')
    }
  }
  return list as number[][]
}

/** Recherche de nom figée sur les adresses épinglées (aucune requête DNS). */
export function pinnedLookup(addresses: string[]): LookupFunction {
  let next = 0
  return ((_hostname: string, options: { all?: boolean }, callback: (...args: unknown[]) => void) => {
    const list = addresses.map(a => ({ address: a, family: isIP(a) }))
    if (options && typeof options === 'object' && options.all) {
      callback(null, list)
      return
    }
    const pick = list[next++ % list.length]!
    callback(null, pick.address, pick.family)
  }) as unknown as LookupFunction
}

export class OllamaClient {
  constructor(private readonly target: OllamaTarget) {
    if (target.addresses.length === 0) throw new Error('no pinned address')
  }

  /** Options d'une requête : adresse épinglée, nom TLS, vérification du certificat. */
  private requestOptions(method: 'GET' | 'POST', path: string, headers: Record<string, string>, timeoutMs: number): https.RequestOptions {
    const t = this.target
    const options: https.RequestOptions = {
      method,
      host: t.host,
      port: t.port,
      path,
      headers,
      lookup: pinnedLookup(t.addresses),
      agent: false,
      timeout: timeoutMs,
    }
    if (t.scheme === 'https') {
      options.servername = isIP(t.host) ? undefined : t.host
      // Vérification du certificat sauf choix explicite de l'administrateur
      // (skip_tls_verify) : le chiffrement reste, l'identité du serveur n'est plus prouvée.
      const verify = t.verifyTls !== false
      options.ca = verify && t.caPem ? [...rootCertificates, t.caPem] : undefined
      options.rejectUnauthorized = verify
      options.minVersion = 'TLSv1.2'
    }
    return options
  }

  private request(method: 'GET' | 'POST', path: string, body: unknown, timeoutMs: number): Promise<{ json: unknown, bytesSent: number }> {
    const t = this.target
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), 'utf8')
    const headers: Record<string, string> = { 'accept': 'application/json', 'user-agent': 'scanoria-ai' }
    if (payload) {
      headers['content-type'] = 'application/json'
      headers['content-length'] = String(payload.length)
    }
    if (t.token) headers.authorization = `Bearer ${t.token}`
    const options = this.requestOptions(method, path, headers, timeoutMs)
    const mod = t.scheme === 'https' ? https : http
    return new Promise((resolve, reject) => {
      let settled = false
      const track: { phase?: ReturnType<typeof trackPhase> } = {}
      const fail = (err: OllamaError, cause?: unknown) => {
        if (settled) return
        settled = true
        reject(annotate(err, track.phase?.get() ?? 'connect', cause))
      }
      const req = mod.request(options, (res) => {
        track.phase?.set('stream')
        const chunks: Buffer[] = []
        let size = 0
        res.on('data', (c: Buffer) => {
          size += c.length
          if (size > MAX_RESPONSE) {
            req.destroy()
            fail(new OllamaError('protocol', 'response too large'))
            return
          }
          chunks.push(c)
        })
        res.on('end', () => {
          if (settled) return
          const status = res.statusCode ?? 0
          if (status < 200 || status >= 300) {
            fail(new OllamaError('http', `HTTP ${status}`, status))
            return
          }
          try {
            const json: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
            settled = true
            resolve({ json, bytesSent: payload?.length ?? 0 })
          }
          catch {
            fail(new OllamaError('protocol', 'invalid JSON response'))
          }
        })
        res.on('error', () => fail(new OllamaError('network', 'response error')))
      })
      const timer = setTimeout(() => {
        req.destroy()
        fail(new OllamaError('timeout', `timed out after ${timeoutMs} ms`))
      }, timeoutMs)
      req.on('timeout', () => {
        req.destroy()
        fail(new OllamaError('timeout', `timed out after ${timeoutMs} ms`))
      })
      track.phase = trackPhase(req, t.scheme === 'https')
      req.on('error', (err: Error) => fail(new OllamaError('network', err.message.slice(0, 200)), err))
      req.on('close', () => clearTimeout(timer))
      if (payload) req.write(payload)
      req.end()
    })
  }

  async version(timeoutMs = 5000): Promise<string> {
    const { json } = await this.request('GET', '/api/version', undefined, timeoutMs)
    const v = (json as { version?: unknown }).version
    if (typeof v !== 'string' || !/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/.test(v)) throw new OllamaError('protocol', 'invalid version')
    return v
  }

  async tags(timeoutMs = 10_000): Promise<{ name: string, digest: string, size: number }[]> {
    const { json } = await this.request('GET', '/api/tags', undefined, timeoutMs)
    const models = (json as { models?: unknown }).models
    if (!Array.isArray(models)) throw new OllamaError('protocol', 'invalid tags')
    return models.slice(0, 200).flatMap((m: unknown) => {
      const o = m as { name?: unknown, model?: unknown, digest?: unknown, size?: unknown }
      const name = typeof o.name === 'string' ? o.name : typeof o.model === 'string' ? o.model : null
      if (!name || name.length > 200 || typeof o.digest !== 'string' || !/^(sha256:)?[0-9a-f]{12,64}$/.test(o.digest)) return []
      return [{ name, digest: o.digest.replace(/^sha256:/, ''), size: typeof o.size === 'number' ? o.size : 0 }]
    })
  }

  async show(model: string, timeoutMs = 10_000): Promise<Record<string, unknown>> {
    const { json } = await this.request('POST', '/api/show', { model }, timeoutMs)
    if (!json || typeof json !== 'object') throw new OllamaError('protocol', 'invalid show')
    return json as Record<string, unknown>
  }

  private psCache: { at: number, models: Map<string, number> } | undefined

  /**
   * Taille de contexte du modèle déjà chargé par le serveur (/api/ps,
   * context_length), lue au plus toutes les 30 s ; null s'il n'est pas chargé
   * ou si le serveur ne la donne pas. Ollama recharge entièrement un modèle
   * dès qu'une demande change num_ctx : sur un serveur partagé avec d'autres
   * clients du même modèle, chaque demande de Scanoria le déchargeait et le
   * rechargeait, jusqu'à ne plus jamais répondre (constaté sur un modèle de
   * 14 milliards de paramètres).
   */
  async loadedContext(model: string): Promise<number | null> {
    if (!this.psCache || Date.now() - this.psCache.at > PS_CACHE_MS) {
      const models = new Map<string, number>()
      try {
        const { json } = await this.request('GET', '/api/ps', undefined, 5000)
        const list = (json as { models?: unknown }).models
        for (const m of Array.isArray(list) ? list : []) {
          const o = m as { name?: unknown, model?: unknown, context_length?: unknown }
          const ctx = o.context_length
          if (typeof ctx !== 'number' || !Number.isInteger(ctx) || ctx < MIN_REUSED_CTX || ctx > 10_000_000) continue
          for (const n of [o.name, o.model]) if (typeof n === 'string') models.set(n, ctx)
        }
      }
      catch {
        // /api/ps absent (proxy, ancienne version) : la taille demandée est gardée.
      }
      this.psCache = { at: Date.now(), models }
    }
    return this.psCache.models.get(model) ?? null
  }

  /** Taille de contexte envoyée : celle du modèle chargé si elle existe, sinon celle demandée. */
  private async contextSize(req: ChatRequest): Promise<number> {
    return (await this.loadedContext(req.model)) ?? req.numCtx
  }

  /** Une réponse complète, contrainte par le schéma de la tâche (ou texte libre pour le relais). */
  async chat(req: ChatRequest, timeoutMs: number, idle?: IdleTimeouts): Promise<ChatResult> {
    // Serveur lent (relais IA) : la réponse est lue en flux, pour distinguer un
    // modèle qui écrit encore d'un serveur muet ; le résultat rendu est le même.
    if (idle) return this.chatStream({ ...req, temperature: req.temperature ?? 0.1 }, timeoutMs, () => true, idle.betweenMs, idle.firstMs)
    req = { ...req, numCtx: await this.contextSize(req) }
    const options: Record<string, number> = { num_ctx: req.numCtx, temperature: req.temperature ?? 0.1 }
    if (req.maxTokens) options.num_predict = req.maxTokens
    const body: Record<string, unknown> = {
      model: req.model,
      messages: req.messages.map(m => ({ role: m.role, content: m.content })),
      stream: false,
      options,
      keep_alive: '10m',
    }
    if (req.format !== null) body.format = req.format
    if (req.think === false) body.think = false
    const started = Date.now()
    const { json, bytesSent } = await this.request('POST', '/api/chat', body, timeoutMs)
    const content = (json as { message?: { content?: unknown } }).message?.content
    if (typeof content !== 'string') throw new OllamaError('protocol', 'missing message content')
    const timings = ollamaTimings(json)
    return { content: stripReasoning(content), bytesSent, durationMs: Date.now() - started, ...(timings ? { timings } : {}) }
  }

  /**
   * I21 (0.9) : réponse en flux (NDJSON d'Ollama, « stream: true ») pour
   * l'assistant de la console, en texte libre. onText reçoit le texte visible
   * cumulé (raisonnement retiré, y compris un bloc <think> encore ouvert) ;
   * s'il rend false, la requête est interrompue (demande annulée) et l'appel
   * échoue en « cancelled ». Le champ « thinking » éventuel n'est jamais lu.
   * timeoutMs borne l'appel entier, idleMs l'attente entre deux morceaux et
   * firstMs celle du premier (par défaut idleMs). Un morceau de raisonnement
   * (« thinking ») compte comme un signe de vie.
   */
  async chatStream(req: ChatRequest, timeoutMs: number, onText: (visible: string) => boolean | Promise<boolean>, idleMs = 60_000, firstMs = idleMs): Promise<ChatResult> {
    return await this.streamChat({ ...req, numCtx: await this.contextSize(req) }, timeoutMs, onText, idleMs, firstMs)
  }

  private streamChat(req: ChatRequest, timeoutMs: number, onText: (visible: string) => boolean | Promise<boolean>, idleMs: number, firstMs: number): Promise<ChatResult> {
    const t = this.target
    const options: Record<string, number> = { num_ctx: req.numCtx, temperature: req.temperature ?? 0.2 }
    if (req.maxTokens) options.num_predict = req.maxTokens
    const body: Record<string, unknown> = {
      model: req.model,
      messages: req.messages.map(m => ({ role: m.role, content: m.content })),
      stream: true,
      options,
      keep_alive: '10m',
    }
    if (req.format !== null) body.format = req.format
    if (req.think === false) body.think = false
    const payload = Buffer.from(JSON.stringify(body), 'utf8')
    const headers: Record<string, string> = {
      'accept': 'application/x-ndjson', 'user-agent': 'scanoria-ai', 'content-type': 'application/json', 'content-length': String(payload.length),
    }
    if (t.token) headers.authorization = `Bearer ${t.token}`
    const options2 = this.requestOptions('POST', '/api/chat', headers, timeoutMs)
    const mod = t.scheme === 'https' ? https : http
    const started = Date.now()
    return new Promise((resolve, reject) => {
      let settled = false
      let raw = ''
      let size = 0
      let pending = ''
      let chain: Promise<void> = Promise.resolve()
      let firstAt: number | undefined
      let timings: CallTimings | null = null
      const track: { phase?: ReturnType<typeof trackPhase> } = {}
      const done = (err: Error | null, cause?: unknown) => {
        if (settled) return
        settled = true
        clearTimeout(total)
        clearTimeout(idle)
        if (err) {
          req.destroy()
          reject(err instanceof OllamaError ? annotate(err, track.phase?.get() ?? 'connect', cause) : err)
        }
        else resolve({ content: stripReasoning(raw), bytesSent: payload.length, durationMs: Date.now() - started, ...(timings ? { timings } : {}) })
      }
      let idle: NodeJS.Timeout = setTimeout(() => done(new OllamaError('timeout', `no data for ${firstMs} ms`)), firstMs)
      const total = setTimeout(() => done(new OllamaError('timeout', `timed out after ${timeoutMs} ms`)), timeoutMs)
      const line = (l: string) => {
        if (!l.trim()) return
        let j: { message?: { content?: unknown }, done?: unknown, error?: unknown }
        try {
          j = JSON.parse(l) as typeof j
        }
        catch {
          done(new OllamaError('protocol', 'invalid stream line'))
          return
        }
        if (typeof j.error === 'string') {
          done(new OllamaError('http', 'stream error'))
          return
        }
        const piece = j.message?.content
        if (typeof piece === 'string' && piece) {
          raw += piece
          const visible = visibleText(raw)
          chain = chain.then(async () => {
            if (!settled && !(await onText(visible))) done(new OllamaError('cancelled', 'cancelled'))
          // Erreur interne (base…) : pas une annulation, la tâche est traitée comme en échec.
          }).catch((e: unknown) => done(e instanceof Error ? e : new Error(String(e))))
        }
        if (j.done === true) {
          timings = ollamaTimings(j, firstAt === undefined ? undefined : firstAt - started)
          void chain.then(() => done(null))
        }
      }
      const req = mod.request(options2, (res) => {
        const status = res.statusCode ?? 0
        if (status < 200 || status >= 300) {
          res.resume()
          done(new OllamaError('http', `HTTP ${status}`, status))
          return
        }
        track.phase?.set('first-chunk')
        res.setEncoding('utf8')
        res.on('data', (c: string) => {
          track.phase?.set('stream')
          // Premier morceau (raisonnement compris) : fin de l'attente vue par Scanoria.
          if (firstAt === undefined) firstAt = Date.now()
          clearTimeout(idle)
          idle = setTimeout(() => done(new OllamaError('timeout', `no data for ${idleMs} ms`)), idleMs)
          size += Buffer.byteLength(c, 'utf8')
          if (size > MAX_RESPONSE) {
            done(new OllamaError('protocol', 'response too large'))
            return
          }
          pending += c
          let nl = pending.indexOf('\n')
          while (nl >= 0 && !settled) {
            line(pending.slice(0, nl))
            pending = pending.slice(nl + 1)
            nl = pending.indexOf('\n')
          }
        })
        res.on('end', () => {
          if (pending && !settled) line(pending)
          // Flux terminé sans « done » : réponse incomplète, jamais montrée comme finale.
          void chain.then(() => done(new OllamaError('protocol', 'stream ended early')))
        })
        res.on('error', () => done(new OllamaError('network', 'response error')))
        res.on('aborted', () => done(new OllamaError('network', 'response aborted')))
      })
      track.phase = trackPhase(req, t.scheme === 'https')
      req.on('timeout', () => done(new OllamaError('timeout', `timed out after ${timeoutMs} ms`)))
      req.on('error', (err: Error) => done(new OllamaError('network', err.message.slice(0, 200)), err))
      req.write(payload)
      req.end()
    })
  }

  /** Embeddings (I7) : une liste de textes déjà masqués, un vecteur par texte. */
  async embed(model: string, input: string[], timeoutMs: number): Promise<EmbedResult> {
    if (input.length === 0 || input.length > EMBED_MAX_INPUTS) throw new OllamaError('protocol', 'invalid embed batch')
    const started = Date.now()
    const { json, bytesSent } = await this.request('POST', '/api/embed', { model, input, truncate: true, keep_alive: '10m' }, timeoutMs)
    const timings = ollamaTimings(json)
    return { embeddings: parseEmbeddings(json, input.length), bytesSent, durationMs: Date.now() - started, ...(timings ? { timings } : {}) }
  }
}
