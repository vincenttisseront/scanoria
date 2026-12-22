// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.13 (M1) : serveur MCP à deux époques, sans base de données. Choix de
// l'époque requête par requête, contrôles des en-têtes et de _meta de la
// révision 2026-07-28, forme des résultats ; comportement 2025-11-25 conservé.

import type pg from 'pg'
import { describe, expect, it } from 'vitest'
import { LATEST_PROTOCOL, LEGACY_VERSIONS, PROTOCOL_VERSIONS, decodeHeaderValue, handleMessage, type TransportHeaders } from '../../server/mcp/protocol'
import type { McpCaller } from '../../server/mcp/tokens'

// Aucune des requêtes d'ici ne doit toucher la base.
const noDb = new Proxy({}, {
  get: () => {
    throw new Error('base de données inattendue')
  },
}) as unknown as pg.Pool

const caller: McpCaller = {
  tokenId: '00000000-0000-0000-0000-000000000000', prefix: 'scp_test', userId: 1, username: 'essai',
  role: 'viewer', locale: 'en', scopes: ['read'], projectIds: null,
}
const meta = (version: unknown = LATEST_PROTOCOL) => ({
  'io.modelcontextprotocol/protocolVersion': version,
  'io.modelcontextprotocol/clientInfo': { name: 'essai', version: '0' },
  'io.modelcontextprotocol/clientCapabilities': {},
})
type Result = Record<string, unknown> & { resultType?: string }
const send = async (body: unknown, headers: TransportHeaders = {}) => {
  const out = await handleMessage(noDb, caller, body, '9.9.9', headers)
  const r = out.response as { result?: Result, error?: { code: number, message: string, data?: unknown } } | null
  return { status: out.status, result: r?.result, error: r?.error, record: out.record }
}
/** Requête 2026-07-28 bien formée ; « headers » et « params » remplacent les valeurs. */
const modern = (method: string, params: Record<string, unknown> = {}, headers: Partial<TransportHeaders> = {}) =>
  send({ jsonrpc: '2.0', id: 1, method, params: { _meta: meta(), ...params } },
    { protocolVersion: LATEST_PROTOCOL, method, ...(typeof params.name === 'string' ? { name: params.name } : {}), ...headers })
const legacy = (method: string, params?: unknown, headers: TransportHeaders = {}) => send({ jsonrpc: '2.0', id: 1, method, params }, headers)

const SERVER_INFO = { 'io.modelcontextprotocol/serverInfo': { name: 'scanoria', title: 'Scanoria', version: '9.9.9' } }

describe('MCP 2026-07-28 : requêtes sans état', () => {
  it('server/discover : versions, capacités, instructions, identité et indication de cache', async () => {
    const r = await modern('server/discover')
    expect(r.status).toBe(200)
    expect(r.result).toEqual({
      resultType: 'complete',
      supportedVersions: ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'],
      capabilities: { tools: { listChanged: false } },
      instructions: expect.stringContaining('data'),
      ttlMs: 300_000,
      cacheScope: 'private',
      _meta: SERVER_INFO,
    })
    expect(r.record).toMatchObject({ method: 'server/discover', outcome: 'ok' })
  })

  it('tools/list : resultType, indication de cache, ordre stable', async () => {
    const r = await modern('tools/list')
    expect(r.status).toBe(200)
    expect(r.result).toMatchObject({ resultType: 'complete', ttlMs: 300_000, cacheScope: 'private', _meta: SERVER_INFO })
    const names = (r.result!.tools as { name: string }[]).map(t => t.name)
    expect(names).toContain('list_projects')
    expect(((await modern('tools/list')).result!.tools as { name: string }[]).map(t => t.name)).toEqual(names)
  })

  it('tools/call : le résultat d\'un outil, même en erreur, porte resultType', async () => {
    const r = await modern('tools/call', { name: 'list_projects', arguments: { inconnu: 1 } })
    expect(r.status).toBe(200)
    expect(r.result).toMatchObject({ resultType: 'complete', isError: true, structuredContent: { error: 'E_VALIDATION' }, _meta: SERVER_INFO })
    const unknown = await modern('tools/call', { name: 'approve_exception' })
    expect(unknown.error?.code).toBe(-32602)
  })

  it('méthodes retirées ou absentes : 404 et -32601', async () => {
    for (const method of ['initialize', 'ping', 'resources/list', 'subscriptions/listen', 'logging/setLevel']) {
      const r = await modern(method)
      expect([method, r.status, r.error?.code]).toEqual([method, 404, -32601])
    }
  })

  it('en-têtes absents ou différents du corps : 400 et -32020', async () => {
    const cases: [string, Record<string, unknown>, Partial<TransportHeaders>, string][] = [
      ['tools/list', {}, { protocolVersion: undefined }, 'MCP-Protocol-Version'],
      ['tools/list', {}, { protocolVersion: '2025-11-25' }, 'MCP-Protocol-Version'],
      ['tools/list', {}, { method: undefined }, 'Mcp-Method'],
      ['tools/list', {}, { method: 'tools/call' }, 'Mcp-Method'],
      ['tools/call', { name: 'list_projects' }, { name: undefined }, 'Mcp-Name'],
      ['tools/call', { name: 'list_projects' }, { name: 'get_verdict' }, 'Mcp-Name'],
      ['tools/call', { name: 'list_projects' }, { name: '=?base64?%%%?=' }, 'Mcp-Name'],
      ['tools/call', {}, {}, 'Mcp-Name'],
    ]
    for (const [method, params, headers, header] of cases) {
      const r = await modern(method, params, headers)
      expect([r.status, r.error?.code], `${method} ${header}`).toEqual([400, -32020])
      expect(r.error?.message).toContain(header)
      // Seul un tools/call refusé est journalisé, sans le nom d'outil annoncé.
      if (method === 'tools/call') expect(r.record).toMatchObject({ tool: null, outcome: 'error', errorCode: 'E_HEADER_MISMATCH' })
      else expect(r.record).toBeNull()
    }
  })

  it('Mcp-Name encodé en base64 : décodé avant comparaison', async () => {
    const encoded = `=?base64?${Buffer.from('list_projects').toString('base64')}?=`
    const r = await modern('tools/call', { name: 'list_projects', arguments: { inconnu: 1 } }, { name: encoded })
    expect(r.status).toBe(200)
    expect(decodeHeaderValue(encoded)).toBe('list_projects')
    expect(decodeHeaderValue('simple')).toBe('simple')
    expect(decodeHeaderValue('=?base64?abc?=')).toBeNull()
    expect(decodeHeaderValue(undefined)).toBeNull()
  })

  it('_meta incomplet : 400 et -32602', async () => {
    const headers = { protocolVersion: LATEST_PROTOCOL, method: 'tools/list' }
    const noMeta = await legacy('tools/list', {}, headers)
    expect([noMeta.status, noMeta.error?.code]).toEqual([400, -32602])
    expect(noMeta.error?.message).toContain('protocolVersion')
    const noCapabilities = await legacy('tools/list', { _meta: { 'io.modelcontextprotocol/protocolVersion': LATEST_PROTOCOL } }, headers)
    expect([noCapabilities.status, noCapabilities.error?.code]).toEqual([400, -32602])
    expect(noCapabilities.error?.message).toContain('clientCapabilities')
    const bare = await legacy('server/discover')
    expect([bare.status, bare.error?.code]).toEqual([400, -32602])
  })

  it('version non prise en charge : 400, -32022, versions prises en charge et demandée', async () => {
    const r = await send({ jsonrpc: '2.0', id: 1, method: 'server/discover', params: { _meta: meta('2099-01-01') } }, { protocolVersion: '2099-01-01', method: 'server/discover' })
    expect(r.status).toBe(400)
    expect(r.error).toEqual({ code: -32022, message: 'Unsupported protocol version', data: { supported: [...PROTOCOL_VERSIONS], requested: '2099-01-01' } })
    const header = await legacy('tools/list', undefined, { protocolVersion: '1999-01-01' })
    expect([header.status, header.error?.code]).toEqual([400, -32022])
    const note = await send({ jsonrpc: '2.0', method: 'notifications/initialized' }, { protocolVersion: '1999-01-01' })
    expect(note.status).toBe(400)
  })
})

describe('MCP 2025-11-25 et antérieures : inchangé', () => {
  it('initialize : version héritée demandée, sinon la plus récente héritée, jamais 2026-07-28', async () => {
    for (const asked of LEGACY_VERSIONS) {
      expect((await legacy('initialize', { protocolVersion: asked })).result?.protocolVersion).toBe(asked)
    }
    for (const asked of [LATEST_PROTOCOL, '2099-01-01', undefined]) {
      expect((await legacy('initialize', { protocolVersion: asked })).result?.protocolVersion).toBe('2025-11-25')
    }
  })

  it('pas de resultType ni d\'indication de cache ; ping et méthode inconnue en 200', async () => {
    const list = await legacy('tools/list', undefined, { protocolVersion: '2025-11-25' })
    expect(Object.keys(list.result!)).toEqual(['tools'])
    expect((await legacy('ping')).result).toEqual({})
    const unknown = await legacy('resources/list')
    expect([unknown.status, unknown.error?.code]).toEqual([200, -32601])
    // Un _meta hérité (jeton de progression) ne fait pas passer en 2026-07-28.
    expect((await legacy('ping', { _meta: { progressToken: 1 } })).status).toBe(200)
  })

  it('notification : 202 sans réponse, dans les deux époques', async () => {
    for (const headers of [{}, { protocolVersion: LATEST_PROTOCOL }]) {
      const r = await send({ jsonrpc: '2.0', method: 'notifications/cancelled' }, headers)
      expect([r.status, r.result, r.error]).toEqual([202, undefined, undefined])
    }
  })
})
