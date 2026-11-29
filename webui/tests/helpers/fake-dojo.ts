// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Faux DefectDojo en mémoire (0.10, chantier B) : types de produit, produits,
// engagements, tests et import « Generic Findings Import » de l'API v2, jeton
// « Token » obligatoire, journal des requêtes, pannes à la demande.

import type { DojoTransport } from '../../server/dojo/client'

export interface FakeDojo {
  transport: DojoTransport
  token: string
  log: string[]
  productTypes: { id: number, name: string }[]
  products: { id: number, name: string, prod_type: number }[]
  engagements: { id: number, product: number, name: string, commit_hash?: string }[]
  imports: { engagement: number, fields: Record<string, string>, report: { findings: Record<string, unknown>[] } }[]
  /** Statut imposé aux N prochaines requêtes (pannes), ou null. */
  failNext: { status: number, count: number } | null
  /** Import accepté mais réponse perdue (une fois). */
  loseImportResponse: boolean
}

function parseMultipart(body: Buffer, contentType: string): { fields: Record<string, string>, file: Buffer | null } {
  const boundary = /boundary=([^;]+)/.exec(contentType)?.[1]
  const fields: Record<string, string> = {}
  let file: Buffer | null = null
  if (!boundary) return { fields, file }
  for (const part of body.toString('utf8').split(`--${boundary}`)) {
    const m = /^\r\nContent-Disposition: form-data; name="([^"]+)"(?:; filename="[^"]+")?\r\n(?:Content-Type: [^\r]+\r\n)?\r\n([\s\S]*)\r\n$/.exec(part)
    if (!m) continue
    if (part.includes('filename=')) file = Buffer.from(m[2]!, 'utf8')
    else fields[m[1]!] = m[2]!
  }
  return { fields, file }
}

export function fakeDojo(host: string, token: string): FakeDojo {
  let next = 1
  const d: FakeDojo = {
    token, log: [], productTypes: [], products: [], engagements: [], imports: [], failNext: null, loseImportResponse: false,
    transport: async () => ({ status: 500, body: Buffer.alloc(0) }),
  }
  const reply = (status: number, data: unknown) => ({ status, body: Buffer.from(JSON.stringify(data)) })
  d.transport = async (url, init) => {
    d.log.push(`${init.method} ${url.pathname}${url.search}`)
    if (url.host !== host) return reply(404, {})
    if (init.headers.authorization !== `Token ${d.token}`) return reply(401, { detail: 'Invalid token.' })
    if (d.failNext && d.failNext.count > 0) {
      d.failNext.count--
      return reply(d.failNext.status, { detail: 'panne' })
    }
    const p = url.pathname
    const body = init.body ?? Buffer.alloc(0)
    const asJson = () => JSON.parse(body.toString('utf8')) as Record<string, unknown>
    if (p === '/api/v2/product_types/' || p === '/api/v2/products/') {
      const list = p === '/api/v2/products/' ? d.products : d.productTypes
      if (init.method === 'GET') {
        const name = url.searchParams.get('name') ?? ''
        // Filtre de l'amont « contient » : le client doit retenir le nom exact.
        return reply(200, { count: list.length, results: list.filter(x => x.name.includes(name)) })
      }
      const j = asJson()
      if (typeof j.name !== 'string') return reply(400, { name: ['required'] })
      const row = { id: next++, name: j.name, prod_type: Number(j.prod_type ?? 0) }
      ;(list as typeof d.products).push(row)
      return reply(201, row)
    }
    if (p === '/api/v2/engagements/' && init.method === 'POST') {
      const j = asJson()
      if (!d.products.some(x => x.id === j.product)) return reply(400, { product: ['invalid'] })
      const row = { id: next++, product: Number(j.product), name: String(j.name), ...(typeof j.commit_hash === 'string' ? { commit_hash: j.commit_hash } : {}) }
      d.engagements.push(row)
      return reply(201, row)
    }
    if (p === '/api/v2/tests/' && init.method === 'GET') {
      const e = Number(url.searchParams.get('engagement'))
      const n = d.imports.filter(i => i.engagement === e).length
      return reply(200, { count: n, results: [] })
    }
    if (p === '/api/v2/import-scan/' && init.method === 'POST') {
      const { fields, file } = parseMultipart(body, init.headers['content-type'] ?? '')
      if (fields.scan_type !== 'Generic Findings Import' || !file) return reply(400, { scan_type: ['invalid'] })
      const engagement = Number(fields.engagement)
      if (!d.engagements.some(e => e.id === engagement)) return reply(400, { engagement: ['invalid'] })
      d.imports.push({ engagement, fields, report: JSON.parse(file.toString('utf8')) })
      if (d.loseImportResponse) {
        d.loseImportResponse = false
        throw new Error('connexion coupée')
      }
      return reply(201, { test: next++, engagement })
    }
    return reply(404, {})
  }
  return d
}
