// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Client de l'API v2 de DefectDojo (0.10, chantier B), pour l'export des
// analyses. Le module tourne sur l'appliance : la console le joint par son nom
// (defectdojo.<appliance>) en HTTPS, connexion épinglée sur 127.0.0.1 (aucune
// résolution DNS, le nom sert au SNI et à la vérification du certificat de
// l'AC interne). Réponses bornées ; aucun texte venu de DefectDojo n'est
// rapporté tel quel : seul un code d'erreur stable sort d'ici.

import { request as httpsRequest } from 'node:https'
import { randomBytes } from 'node:crypto'
import type { LookupAddress } from 'node:dns'

export type DojoErrorCode = 'E_DOJO_UNREACHABLE' | 'E_DOJO_AUTH' | 'E_DOJO_RESPONSE' | 'E_DOJO_REJECTED'

export class DojoError extends Error {
  constructor(readonly code: DojoErrorCode, readonly status: number | null = null, readonly where: string | null = null) {
    // where : méthode et chemin sans paramètres (jamais de jeton ni de contenu), pour le diagnostic.
    super(`${code}${status ? ` (HTTP ${status})` : ''}${where ? ` [${where}]` : ''}`)
    this.name = 'DojoError'
  }
}

export interface DojoHttpResponse { status: number, body: Buffer }
export type DojoTransport = (url: URL, init: { method: string, headers: Record<string, string>, body?: Buffer, timeoutMs: number }) => Promise<DojoHttpResponse>

const MAX_RESPONSE = 1 << 20
const TIMEOUT_MS = 60_000
const IMPORT_TIMEOUT_MS = 300_000

/** Transport HTTPS épinglé sur la boucle locale (le proxy de l'appliance sert defectdojo.<nom>). */
export function loopbackTransport(ca?: string): DojoTransport {
  const lookup = (_h: string, opts: { all?: boolean }, cb: (e: null, a: string | LookupAddress[], f?: number) => void) =>
    opts.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)
  return (url, init) => new Promise((resolve, reject) => {
    if (url.protocol !== 'https:') return reject(new DojoError('E_DOJO_UNREACHABLE'))
    const req = httpsRequest(url, {
      method: init.method,
      headers: { 'accept-encoding': 'identity', ...init.headers },
      lookup: lookup as never,
      timeout: init.timeoutMs,
      ...(ca ? { ca } : {}),
    }, (res) => {
      const chunks: Buffer[] = []
      let size = 0
      res.on('data', (c: Buffer) => {
        size += c.length
        if (size > MAX_RESPONSE) {
          res.destroy()
          reject(new DojoError('E_DOJO_RESPONSE', res.statusCode ?? null))
          return
        }
        chunks.push(c)
      })
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }))
      res.on('error', () => reject(new DojoError('E_DOJO_UNREACHABLE')))
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', () => reject(new DojoError('E_DOJO_UNREACHABLE')))
    req.end(init.body)
  })
}

interface Page<T> { results?: T[], count?: number }

/** Corps multipart/form-data (champs texte et un fichier JSON). */
export function multipart(fields: Record<string, string>, file: { name: string, field: string, content: Buffer }): { body: Buffer, contentType: string } {
  const boundary = `scanoria-${randomBytes(12).toString('hex')}`
  const parts: Buffer[] = []
  for (const [k, v] of Object.entries(fields)) {
    parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`, 'utf8'))
  }
  parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${file.field}"; filename="${file.name}"\r\nContent-Type: application/json\r\n\r\n`, 'utf8'),
    file.content, Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8'))
  return { body: Buffer.concat(parts), contentType: `multipart/form-data; boundary=${boundary}` }
}

function isId(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v > 0
}

export interface EngagementInput {
  name: string
  product: number
  date: string
  description: string
  commit?: string | null
  branch?: string | null
}

export class DojoClient {
  constructor(private readonly base: URL, private readonly token: string, private readonly transport: DojoTransport) {}

  private async call<T>(method: string, path: string, opts: { json?: unknown, form?: { body: Buffer, contentType: string }, timeoutMs?: number } = {}): Promise<T> {
    const url = new URL(path, this.base)
    if (url.origin !== this.base.origin || !url.pathname.startsWith('/api/v2/')) throw new DojoError('E_DOJO_RESPONSE')
    const headers: Record<string, string> = { accept: 'application/json', authorization: `Token ${this.token}` }
    let body: Buffer | undefined
    if (opts.json !== undefined) {
      body = Buffer.from(JSON.stringify(opts.json), 'utf8')
      headers['content-type'] = 'application/json'
    }
    else if (opts.form) {
      body = opts.form.body
      headers['content-type'] = opts.form.contentType
    }
    if (body) headers['content-length'] = String(body.length)
    const where = `${method} ${url.pathname}`
    const res = await this.transport(url, { method, headers, body, timeoutMs: opts.timeoutMs ?? TIMEOUT_MS })
      .catch((e: unknown) => {
        throw e instanceof DojoError ? new DojoError(e.code, e.status, where) : e
      })
    if (res.status === 401 || res.status === 403) throw new DojoError('E_DOJO_AUTH', res.status, where)
    if (res.status === 400) throw new DojoError('E_DOJO_REJECTED', 400, where)
    if (res.status < 200 || res.status > 299) throw new DojoError('E_DOJO_RESPONSE', res.status, where)
    try {
      return JSON.parse(res.body.toString('utf8')) as T
    }
    catch {
      throw new DojoError('E_DOJO_RESPONSE', res.status, `${where} (JSON)`)
    }
  }

  /** Identifiant de l'objet de ce nom exact, ou null (le filtre de l'amont n'est pas forcément exact). */
  private async findByName(kind: 'product_types' | 'products', name: string): Promise<number | null> {
    const page = await this.call<Page<{ id?: unknown, name?: unknown }>>('GET', `/api/v2/${kind}/?name=${encodeURIComponent(name)}&limit=100`)
    const hit = (Array.isArray(page.results) ? page.results : []).find(r => r.name === name && isId(r.id))
    return hit ? hit.id as number : null
  }

  private async created(kind: string, body: unknown): Promise<number> {
    const r = await this.call<{ id?: unknown }>('POST', `/api/v2/${kind}/`, { json: body })
    if (!isId(r.id)) throw new DojoError('E_DOJO_RESPONSE', null, `POST /api/v2/${kind}/ (id)`)
    return r.id
  }

  async ensureProductType(name: string): Promise<number> {
    return await this.findByName('product_types', name)
      ?? await this.created('product_types', { name, description: 'Scanoria' })
  }

  async ensureProduct(name: string, description: string, prodType: number): Promise<number> {
    return await this.findByName('products', name)
      ?? await this.created('products', { name, description, prod_type: prodType })
  }

  async createEngagement(e: EngagementInput): Promise<number> {
    return this.created('engagements', {
      name: e.name,
      product: e.product,
      target_start: e.date,
      target_end: e.date,
      status: 'Completed',
      engagement_type: 'CI/CD',
      description: e.description,
      deduplication_on_engagement: false,
      ...(e.commit ? { commit_hash: e.commit } : {}),
      ...(e.branch ? { branch_tag: e.branch } : {}),
    })
  }

  /** Nombre de tests déjà importés dans l'engagement (reprise après une réponse perdue). */
  async testCount(engagement: number): Promise<number> {
    const page = await this.call<Page<unknown>>('GET', `/api/v2/tests/?engagement=${engagement}&limit=1`)
    return typeof page.count === 'number' && page.count >= 0 ? page.count : 0
  }

  async importFindings(engagement: number, date: string, report: Buffer): Promise<void> {
    const form = multipart({
      scan_type: 'Generic Findings Import',
      engagement: String(engagement),
      scan_date: date,
      test_title: 'Scanoria',
      minimum_severity: 'Info',
      active: 'true',
      verified: 'false',
      close_old_findings: 'false',
      // Le fichier vient de la console : aucun groupe ni étiquette déduits par l'amont.
      create_finding_groups_for_all_findings: 'false',
    }, { name: 'scanoria.json', field: 'file', content: report })
    await this.call('POST', '/api/v2/import-scan/', { form, timeoutMs: IMPORT_TIMEOUT_MS })
  }
}
