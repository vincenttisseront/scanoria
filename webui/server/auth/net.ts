// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : accès réseau des fournisseurs d'identité.
// - Annuaire LDAP et fournisseur OIDC sont sur le réseau de l'entreprise :
//   adresses privées admises, mais jamais le bouclage, le lien local ni la
//   multidiffusion (même contrôle que les forges, au moment de la connexion,
//   sans second appel DNS).
// - HTTPS seulement, certificat vérifié (AC propre facultative), aucune
//   redirection suivie, délai et taille de réponse bornés.
// Les tests remplacent la politique d'adresses et le transport HTTP.

import { createHttpsTransport, forbiddenResolvedAddress, forgeGuardedLookup, type FetchLike } from '../forges/http'
import { IdpError, classifyNetworkError } from './errors'

let refuse: (address: string) => boolean = forbiddenResolvedAddress
let transportOverride: FetchLike | null = null

/** Tests seulement : politique d'adresses (annuaire et fournisseur de test sur 127.0.0.1). */
export function setIdpAddressPolicy(fn?: (address: string) => boolean): void {
  refuse = fn ?? forbiddenResolvedAddress
}

/** Tests seulement : transport HTTP du fournisseur OIDC (faux fournisseur en mémoire). */
export function setIdpTransport(fn?: FetchLike | null): void {
  transportOverride = fn ?? null
}

/** Résolution contrôlée pour tls.connect (annuaire LDAPS). */
export function idpLookup() {
  return forgeGuardedLookup(a => refuse(a))
}

export const IDP_HTTP_TIMEOUT_MS = 10_000
export const IDP_HTTP_MAX_BYTES = 256 * 1024

export interface IdpHttpRequest {
  method?: 'GET' | 'POST'
  headers?: Record<string, string>
  body?: string
  ca?: string
  timeoutMs?: number
  maxBytes?: number
}

async function readBounded(res: Response, maxBytes: number): Promise<Buffer> {
  if (Number(res.headers.get('content-length') ?? '0') > maxBytes) {
    await res.body?.cancel().catch(() => {})
    throw new IdpError('E_IDP_TOO_LARGE')
  }
  if (!res.body) return Buffer.alloc(0)
  const reader = res.body.getReader()
  const chunks: Buffer[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > maxBytes) {
      await reader.cancel().catch(() => {})
      throw new IdpError('E_IDP_TOO_LARGE')
    }
    chunks.push(Buffer.from(value))
  }
  return Buffer.concat(chunks)
}

/** Requête HTTPS vers le fournisseur ; JSON objet attendu. */
export async function idpJson(url: string, req: IdpHttpRequest = {}): Promise<{ status: number, data: Record<string, unknown> }> {
  let target: URL
  try {
    target = new URL(url)
  }
  catch {
    throw new IdpError('E_IDP_URL')
  }
  if (target.protocol !== 'https:' || target.username || target.password) throw new IdpError('E_IDP_URL')
  const transport = transportOverride ?? createHttpsTransport({ refuseAddress: a => refuse(a), ...(req.ca ? { ca: req.ca } : {}) })
  const ctrl = AbortSignal.timeout(req.timeoutMs ?? IDP_HTTP_TIMEOUT_MS)
  let res: Response
  try {
    res = await transport(target.toString(), {
      method: req.method ?? 'GET',
      headers: { 'accept': 'application/json', 'user-agent': 'scanoria', ...req.headers },
      body: req.body,
      redirect: 'manual',
      signal: ctrl,
    })
  }
  catch (err) {
    throw classifyNetworkError(err)
  }
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel().catch(() => {})
    throw new IdpError('E_IDP_RESPONSE', `HTTP_${res.status}`)
  }
  let body: Buffer
  try {
    body = await readBounded(res, req.maxBytes ?? IDP_HTTP_MAX_BYTES)
  }
  catch (err) {
    throw classifyNetworkError(err)
  }
  let data: unknown
  try {
    data = JSON.parse(body.toString('utf8'))
  }
  catch {
    throw new IdpError('E_IDP_RESPONSE', `HTTP_${res.status}`)
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new IdpError('E_IDP_RESPONSE', `HTTP_${res.status}`)
  return { status: res.status, data: data as Record<string, unknown> }
}
