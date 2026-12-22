// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /mcp (1.4.0, M1) : point MCP de l'appliance, transport Streamable HTTP sans
// état. Hors de /api : ni session, ni CSRF ; l'authentification est un jeton
// MCP personnel « Authorization: Bearer scp_… » (M2) ou un jeton d'accès OAuth
// « sco_… » (M6, 1.4.4), vérifié à chaque requête.
// - un message JSON-RPC par requête, réponse application/json (ou 202 pour
//   une notification) ; GET et DELETE : 405 (mcp.get.ts, mcp.delete.ts).
// - En-têtes MCP-Protocol-Version, Mcp-Method et Mcp-Name contrôlés contre le
//   corps par le protocole (400, ou 404 pour une méthode inconnue en
//   2026-07-28).
// - En-tête Origin présent et étranger au nom de la console : refusé (contre
//   le rebond DNS, exigé par la spécification).
// - 300 requêtes par minute par jeton ; 30 jetons refusés par adresse et par
//   tranche de 10 minutes ; interrupteur global de la page « Accès MCP ».
// - Chaque tools/call est journalisé sans contenu (mcp_calls).

import { defineEventHandler, getHeader, getRequestHost, readRawBody, setHeader, setResponseStatus, type H3Event } from 'h3'
import { getPool } from '../utils/db'
import { clientAddress } from '../utils/http'
import { getConfig } from '../utils/config'
import { getRunningVersion } from '../utils/appliance'
import { FixedWindowLimiter } from '../utils/ratelimit'
import { verifyMcpToken } from '../mcp/tokens'
import { RPC, handleMessage } from '../mcp/protocol'
import { getMcpSettings, recordCall } from '../mcp/settings'
import { oauthIssuer } from '../mcp/http'

export const mcpTokenLimiter = new FixedWindowLimiter(300, 60_000)
export const badMcpTokenLimiter = new FixedWindowLimiter(30, 10 * 60_000)
const MAX_BODY = 256 * 1024

function json(event: H3Event, status: number, body: unknown) {
  setResponseStatus(event, status)
  setHeader(event, 'content-type', 'application/json')
  return JSON.stringify(body)
}

function rpcError(event: H3Event, status: number, code: number, message: string) {
  return json(event, status, { jsonrpc: '2.0', id: null, error: { code, message } })
}

function sameOrigin(origin: string, host: string | undefined): boolean {
  try {
    return !!host && new URL(origin).host === host
  }
  catch {
    return false
  }
}

export default defineEventHandler(async (event) => {
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'x-content-type-options', 'nosniff')
  const origin = getHeader(event, 'origin')
  if (origin && !sameOrigin(origin, getRequestHost(event, { xForwardedHost: false }))) return json(event, 403, { error: 'E_ORIGIN' })

  const db = getPool()
  if (!(await getMcpSettings(db)).enabled) return json(event, 403, { error: 'E_MCP_DISABLED' })

  const ip = clientAddress(event) ?? 'unknown'
  const m = /^bearer\s+(\S+)$/i.exec(getHeader(event, 'authorization') ?? '')
  const check = m ? await verifyMcpToken(db, m[1]!) : null
  if (!check?.ok) {
    if (!badMcpTokenLimiter.hit(ip)) {
      setHeader(event, 'retry-after', badMcpTokenLimiter.retryAfterSeconds(ip))
      return json(event, 429, { error: 'E_RATE_LIMITED' })
    }
    // 1.4.4 (M6) : l'en-tête indique les métadonnées de la ressource (RFC 9728)
    // par lesquelles un client découvre le serveur d'autorisation intégré.
    const prm = `${await oauthIssuer(event)}/.well-known/oauth-protected-resource/mcp`
    setHeader(event, 'www-authenticate', `Bearer realm="scanoria-mcp", resource_metadata="${prm}", scope="read"${check ? ', error="invalid_token"' : ''}`)
    return json(event, 401, { error: check ? check.code : 'E_UNAUTHENTICATED' })
  }
  const caller = check.caller
  if (!mcpTokenLimiter.hit(caller.tokenId)) {
    setHeader(event, 'retry-after', mcpTokenLimiter.retryAfterSeconds(caller.tokenId))
    return json(event, 429, { error: 'E_RATE_LIMITED' })
  }

  // Taille annoncée refusée avant toute lecture ; la taille réelle est revérifiée ensuite.
  if (Number(getHeader(event, 'content-length') ?? 0) > MAX_BODY) return rpcError(event, 413, RPC.invalidRequest, 'request too large')
  const raw = await readRawBody(event, 'utf8')
  if (!raw || Buffer.byteLength(raw, 'utf8') > MAX_BODY) return rpcError(event, 400, RPC.invalidRequest, 'empty or too large request')
  let body: unknown
  try {
    body = JSON.parse(raw)
  }
  catch {
    return rpcError(event, 400, RPC.parse, 'parse error')
  }

  const started = performance.now()
  const version = await getRunningVersion(getConfig().versionFile).catch(() => null) ?? 'unknown'
  const { status, response, record } = await handleMessage(db, caller, body, version, {
    protocolVersion: getHeader(event, 'mcp-protocol-version'),
    method: getHeader(event, 'mcp-method'),
    name: getHeader(event, 'mcp-name'),
  }, () => oauthIssuer(event))
  if (record) {
    await recordCall(db, { ...record, tokenId: caller.tokenId, userId: caller.userId, durationMs: performance.now() - started })
      .catch(e => console.error('mcp: call journal failed:', e instanceof Error ? e.message : e))
  }
  if (!response) {
    setResponseStatus(event, status)
    return ''
  }
  return json(event, status, response)
})
