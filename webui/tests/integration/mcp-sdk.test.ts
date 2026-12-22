// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.4 (M1, M6, M7) : batterie du SDK MCP officiel (@modelcontextprotocol/client)
// contre le point MCP de l'appliance servi en HTTPS (AC jetable), avec un vrai
// PostgreSQL 16 :
// - client Streamable HTTP avec OAuth : découverte (RFC 9728, RFC 8414),
//   enregistrement dynamique, PKCE, consentement, contrôle de « iss » (RFC
//   9207), appels d'outils, rafraîchissement automatique après expiration ;
// - pont stdio scanoria-mcp lancé par le transport stdio du SDK, avec un jeton
//   personnel et l'AC de l'appliance ; erreurs du pont (adresse, jeton) ;
// - 1.4.13 : les mêmes parcours avec le client en 2026-07-28, en HTTP et par le
//   pont. Par défaut (tests ci-dessus) le client reste en 2025-11-25.

import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { getCACertificates, setDefaultCACertificates } from 'node:tls'
import { fileURLToPath } from 'node:url'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { Client as McpClient, StreamableHTTPClientTransport, type OAuthClientProvider } from '@modelcontextprotocol/client'
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import mcpRoute, { badMcpTokenLimiter } from '../../server/routes/mcp.post'
import mcpGet from '../../server/routes/mcp.get'
import mcpDelete from '../../server/routes/mcp.delete'
import authorizeRoute from '../../server/routes/oauth/authorize.get'
import tokenRoute from '../../server/routes/oauth/token.post'
import registerRoute from '../../server/routes/oauth/register.post'
import revokeRoute from '../../server/routes/oauth/revoke.post'
import wellKnown from '../../server/middleware/mcp-wellknown'

const BRIDGE = fileURLToPath(new URL('../../../src/rootfs/usr/share/scanoria/client/scanoria-mcp', import.meta.url))
const hasOpenssl = spawnSync('openssl', ['version']).status === 0

/** AC jetable et certificat du serveur pour localhost. */
function makeCerts(dir: string) {
  const run = (...args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' })
  run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-subj', '/CN=Scanoria test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign')
  run('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=localhost')
  return writeFile(join(dir, 'ext.cnf'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n').then(() => {
    run('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '1', '-extfile', 'ext.cnf')
  })
}

describe.skipIf(!DATABASE_URL || !hasOpenssl)('SDK MCP officiel contre le point MCP en HTTPS (1.4.4)', () => {
  let h: Harness
  let operator: Client
  let server: Server
  let dir: string
  let url: string
  let caPath: string
  const defaultCas = getCACertificates('default')

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'scanoria-mcp-sdk-'))
    await makeCerts(dir)
    caPath = join(dir, 'ca.pem')
    const ca = await readFile(caPath, 'utf8')
    setDefaultCACertificates([...defaultCas, ca])
    // Pas de nom d'appliance publié : la console répond sous le nom appelé (localhost:<port>).
    h = await startHarness('mcp-sdk')
    operator = await h.login('sdk-operator', 'operator')
    await h.db.pool.query(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('alpha', 'alpha', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'))`)

    const app = createApp()
    app.use(defineEventHandler((event) => {
      event.context.clientAddress = getHeader(event, 'x-real-ip') ?? '192.0.2.40'
    }))
    app.use(wellKnown)
    const router = createRouter()
    router.post('/mcp', mcpRoute)
    router.get('/mcp', mcpGet)
    router.delete('/mcp', mcpDelete)
    router.get('/oauth/authorize', authorizeRoute)
    router.post('/oauth/token', tokenRoute)
    router.post('/oauth/register', registerRoute)
    router.post('/oauth/revoke', revokeRoute)
    app.use(router)
    server = createServer({ key: await readFile(join(dir, 'srv.key')), cert: await readFile(join(dir, 'srv.pem')) }, toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    url = `https://localhost:${(server.address() as AddressInfo).port}/mcp`
  }, 60_000)

  afterAll(async () => {
    setDefaultCACertificates(defaultCas)
    await new Promise(resolve => server?.close(resolve))
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('client Streamable HTTP avec OAuth : découverte, enregistrement, consentement, outils, rafraîchissement', async () => {
    badMcpTokenLimiter.reset('192.0.2.40')
    const store: { client?: Record<string, unknown>, tokens?: Record<string, unknown>, verifier?: string, authUrl?: URL } = {}
    const provider: OAuthClientProvider = {
      get redirectUrl() {
        return 'http://localhost:43117/callback'
      },
      get clientMetadata() {
        return { client_name: 'Batterie SDK', redirect_uris: ['http://localhost:43117/callback'], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' }
      },
      clientInformation: () => store.client as never,
      saveClientInformation: (c) => {
        store.client = c as never
      },
      tokens: () => store.tokens as never,
      saveTokens: (t) => {
        store.tokens = t as never
      },
      redirectToAuthorization: (u) => {
        store.authUrl = u
      },
      saveCodeVerifier: (v) => {
        store.verifier = v
      },
      codeVerifier: () => store.verifier!,
    }

    // 1. Premier essai : 401, découverte, enregistrement dynamique, redirection vers l'autorisation.
    const t1 = new StreamableHTTPClientTransport(new URL(url), { authProvider: provider })
    const c1 = new McpClient({ name: 'scanoria-sdk-test', version: '1.0.0' })
    await expect(c1.connect(t1)).rejects.toThrow()
    expect(store.client?.client_id).toMatch(/^scc_/)
    const authUrl = store.authUrl!
    expect(authUrl.pathname).toBe('/oauth/authorize')
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256')
    expect(authUrl.searchParams.get('resource')).toBe(url)

    // 2. Navigateur : /oauth/authorize → page de consentement, accord de la personne connectée.
    const r = await fetch(authUrl, { redirect: 'manual' })
    expect(r.status).toBe(302)
    const consent = new URL(r.headers.get('location')!, url)
    const requestId = consent.searchParams.get('request')!
    const d = await h.call(`/api/oauth/requests/${requestId}/decision`, { method: 'POST', client: operator, json: { approve: true, scopes: ['read', 'scan'] } })
    expect(d.status).toBe(200)
    const callback = new URL(d.data.redirect as string)
    expect(callback.origin).toBe('http://localhost:43117')

    // 3. Retour chez le client : le SDK vérifie « iss » puis échange le code.
    await t1.finishAuth(callback.searchParams)
    expect(String(store.tokens?.access_token)).toMatch(/^sco_/)

    const client = new McpClient({ name: 'scanoria-sdk-test', version: '1.0.0' })
    await client.connect(new StreamableHTTPClientTransport(new URL(url), { authProvider: provider }))
    expect(client.getProtocolEra()).toBe('legacy')
    const tools = await client.listTools()
    expect(tools.tools.map(x => x.name)).toEqual(expect.arrayContaining(['list_projects', 'get_verdict', 'start_scan', 'wait_for_verdict']))
    const res = await client.callTool({ name: 'list_projects', arguments: {} })
    expect(JSON.stringify(res)).toContain('alpha')

    // 4. Jeton d'accès retiré côté serveur (expiré) : le SDK rafraîchit seul et rejoue l'appel.
    const before = store.tokens?.refresh_token
    await h.db.pool.query(`DELETE FROM mcp_oauth_tokens WHERE kind = 'access'`)
    const again = await client.callTool({ name: 'list_projects', arguments: {} })
    expect(JSON.stringify(again)).toContain('alpha')
    expect(store.tokens?.refresh_token).not.toBe(before)
    await client.close()
  }, 60_000)

  it('pont stdio scanoria-mcp avec le transport stdio du SDK', async () => {
    const tok = await h.call('/api/account/mcp-tokens', { method: 'POST', client: operator, json: { name: 'pont' } })
    expect(tok.status).toBe(201)
    const client = new McpClient({ name: 'scanoria-bridge-test', version: '1.0.0' })
    await client.connect(new StdioClientTransport({
      command: process.execPath,
      args: [BRIDGE],
      env: { SCANORIA_MCP_URL: url, SCANORIA_MCP_TOKEN: tok.data.token as string, SCANORIA_CA_FILE: caPath, PATH: process.env.PATH ?? '' },
      stderr: 'pipe',
    }))
    const tools = await client.listTools()
    expect(tools.tools.some(x => x.name === 'get_verdict')).toBe(true)
    const res = await client.callTool({ name: 'list_projects', arguments: {} })
    expect(JSON.stringify(res)).toContain('alpha')
    await client.close()
  }, 60_000)

  it('client en 2026-07-28 : server/discover puis outils, en HTTP et par le pont stdio', async () => {
    const tok = await h.call('/api/account/mcp-tokens', { method: 'POST', client: operator, json: { name: 'moderne' } })
    expect(tok.status).toBe(201)
    const token = tok.data.token as string
    const transports = [
      () => new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }),
      () => new StdioClientTransport({
        command: process.execPath,
        args: [BRIDGE],
        env: { SCANORIA_MCP_URL: url, SCANORIA_MCP_TOKEN: token, SCANORIA_CA_FILE: caPath, PATH: process.env.PATH ?? '' },
        stderr: 'pipe',
      }),
    ]
    for (const transport of transports) {
      // « pin » : aucun repli possible sur initialize, contrairement à « auto ».
      for (const mode of [{ pin: '2026-07-28' }, 'auto'] as const) {
        const client = new McpClient({ name: 'scanoria-modern-test', version: '1.0.0' }, { versionNegotiation: { mode } })
        await client.connect(transport())
        expect(client.getNegotiatedProtocolVersion()).toBe('2026-07-28')
        expect(client.getInstructions()).toMatch(/données|data/)
        expect(client.getServerVersion()).toMatchObject({ name: 'scanoria' })
        const tools = await client.listTools()
        expect(tools.tools.some(x => x.name === 'get_verdict')).toBe(true)
        const res = await client.callTool({ name: 'list_projects', arguments: {} })
        expect(JSON.stringify(res)).toContain('alpha')
        await client.close()
      }
    }
  }, 60_000)

  it('pont stdio : adresse, jeton et AC vérifiés ; jeton refusé rendu comme erreur JSON-RPC', async () => {
    // Asynchrone : le serveur HTTPS tourne dans ce processus.
    const run = (env: Record<string, string>, input = '') => new Promise<{ status: number | null, stdout: string, stderr: string }>((resolve) => {
      const child = spawn(process.execPath, [BRIDGE], { env: { PATH: process.env.PATH ?? '', ...env } })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', (b: Buffer) => {
        stdout += b.toString('utf8')
      })
      child.stderr.on('data', (b: Buffer) => {
        stderr += b.toString('utf8')
      })
      child.on('close', status => resolve({ status, stdout, stderr }))
      child.stdin.end(input)
    })
    let p = await run({ SCANORIA_MCP_URL: 'http://localhost/mcp', SCANORIA_MCP_TOKEN: `scp_${'a'.repeat(40)}` })
    expect(p.status).toBe(2)
    expect(p.stderr).toContain('HTTPS')
    p = await run({ SCANORIA_MCP_URL: url, SCANORIA_MCP_TOKEN: 'sco_x' })
    expect(p.status).toBe(2)
    p = await run({ SCANORIA_MCP_URL: url, SCANORIA_MCP_TOKEN: `scp_${'a'.repeat(40)}`, SCANORIA_CA_FILE: join(dir, 'absent.pem') })
    expect(p.status).toBe(2)
    // Sans l'AC de l'appliance : le certificat est refusé, l'erreur revient en JSON-RPC.
    p = await run({ SCANORIA_MCP_URL: url, SCANORIA_MCP_TOKEN: `scp_${'b'.repeat(40)}` }, `${JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'ping' })}\n`)
    expect(JSON.parse(p.stdout.trim())).toMatchObject({ id: 7, error: { code: -32000 } })
    // Jeton inconnu : 401 rendu comme erreur JSON-RPC ; une notification ne produit rien ; ligne illisible.
    badMcpTokenLimiter.reset('192.0.2.40')
    p = await run({ SCANORIA_MCP_URL: url, SCANORIA_MCP_TOKEN: `scp_${'c'.repeat(40)}`, SCANORIA_CA_FILE: caPath },
      [JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'ping' }), JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }), '{pas du json'].join('\n'))
    const lines = p.stdout.trim().split('\n').map(l => JSON.parse(l) as { id: unknown, error: { code: number, message: string } })
    expect(lines).toHaveLength(2)
    expect(lines.find(l => l.id === 8)?.error.code).toBe(-32001)
    expect(lines.find(l => l.id === null)?.error.code).toBe(-32700)
    expect(p.stderr).not.toContain('c'.repeat(40))
  }, 60_000)
})
