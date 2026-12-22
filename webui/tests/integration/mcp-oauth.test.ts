// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.4 (M6) contre un vrai PostgreSQL 16 : serveur d'autorisation OAuth 2.1
// intégré au point MCP.
// - métadonnées RFC 9728 et RFC 8414, en-tête WWW-Authenticate du point MCP ;
// - parcours complet : demande, consentement, code (PKCE S256), jetons, appel
//   MCP avec le jeton d'accès, rafraîchissement avec rotation ;
// - attaques : code rejoué, jeton de rafraîchissement réutilisé, mauvais
//   vérificateur PKCE, audience étrangère, adresse de retour non enregistrée,
//   portée inconnue, portées d'action pour un lecteur ;
// - clients : Claude Code connu d'avance, document de métadonnées (CIMD)
//   téléchargé et vérifié, enregistrement dynamique ;
// - une autorisation par client, révocation par le client, par la console,
//   interrupteur global.

import { createHash, randomBytes } from 'node:crypto'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toWebHandler } from 'h3'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness, type Json } from '../helpers/console-harness'
import mcpRoute, { badMcpTokenLimiter, mcpTokenLimiter } from '../../server/routes/mcp.post'
import authorizeRoute from '../../server/routes/oauth/authorize.get'
import tokenRoute from '../../server/routes/oauth/token.post'
import registerRoute from '../../server/routes/oauth/register.post'
import revokeRoute from '../../server/routes/oauth/revoke.post'
import wellKnown from '../../server/middleware/mcp-wellknown'
import { authorizeLimiter, registerLimiter, revokeLimiter, tokenLimiter } from '../../server/mcp/oauth-http'
import { CLAUDE_CODE_CLIENT_ID, purgeOAuth, setCimdFetcher } from '../../server/mcp/oauth'
import { LEGACY_VERSIONS } from '../../server/mcp/protocol'

const BASE = 'https://analyse.exemple.test'
const ENDPOINT = `${BASE}/mcp`
const REDIRECT = 'http://localhost:3118/callback'
const IP = '192.0.2.30'

const b64url = (b: Buffer) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
function pkce() {
  const verifier = b64url(randomBytes(32))
  return { verifier, challenge: b64url(createHash('sha256').update(verifier).digest()) }
}

describe.skipIf(!DATABASE_URL)('serveur d\'autorisation OAuth du point MCP (1.4.4, PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let operator: Client
  let viewer: Client
  let fetchApp: (path: string, init?: RequestInit) => Promise<Response>
  const ids: Record<string, string> = {}
  const q = <T = Record<string, unknown>>(sql: string, p: unknown[] = []) => h.db.pool.query(sql, p).then(r => r.rows as T[])

  const form = (o: Record<string, string>) => ({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(o).toString(),
  })
  const json = async (r: Response) => {
    const text = await r.text()
    return (text ? JSON.parse(text) : {}) as Json
  }

  /** GET /oauth/authorize ; rend l'adresse de redirection. */
  async function authorize(p: Record<string, string | undefined>) {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(p)) if (v !== undefined) qs.set(k, v)
    const r = await fetchApp(`/oauth/authorize?${qs}`)
    expect(r.status).toBe(302)
    return new URL(r.headers.get('location')!, BASE)
  }

  /** Demande + consentement + échange : rend les jetons. */
  async function fullFlow(client: Client, opts: { clientId?: string, redirect?: string, scope?: string, decision?: Record<string, unknown> } = {}) {
    const { verifier, challenge } = pkce()
    const clientId = opts.clientId ?? CLAUDE_CODE_CLIENT_ID
    const redirect = opts.redirect ?? REDIRECT
    const state = b64url(randomBytes(12))
    const loc = await authorize({ response_type: 'code', client_id: clientId, redirect_uri: redirect, code_challenge: challenge, code_challenge_method: 'S256', state, scope: opts.scope ?? 'read', resource: ENDPOINT })
    expect(loc.pathname).toBe('/oauth/consent')
    const requestId = loc.searchParams.get('request')!
    const d = await h.call(`/api/oauth/requests/${requestId}/decision`, { method: 'POST', client, json: { approve: true, ...opts.decision } })
    expect(d.status, JSON.stringify(d.data)).toBe(200)
    const back = new URL(d.data.redirect as string)
    expect(back.searchParams.get('state')).toBe(state)
    expect(back.searchParams.get('iss')).toBe(BASE)
    const code = back.searchParams.get('code')!
    const t = await fetchApp('/oauth/token', form({ grant_type: 'authorization_code', code, redirect_uri: redirect, client_id: clientId, code_verifier: verifier, resource: ENDPOINT }))
    const body = await json(t)
    expect(t.status, JSON.stringify(body)).toBe(200)
    return { tokens: body as { access_token: string, refresh_token: string, expires_in: number, scope: string, token_type: string }, code, verifier, clientId, redirect, requestId }
  }

  async function mcp(token: string, body: unknown = { jsonrpc: '2.0', id: 1, method: 'tools/list' }) {
    const r = await fetchApp('/mcp', {
      method: 'POST',
      headers: { 'authorization': `Bearer ${token}`, 'content-type': 'application/json', 'accept': 'application/json, text/event-stream' },
      body: JSON.stringify(body),
    })
    return { status: r.status, data: await json(r), headers: r.headers }
  }

  beforeAll(async () => {
    h = await startHarness('mcp-oauth')
    await writeFile(join(h.root, 'state.json'), JSON.stringify({ version: 1, generated_at: new Date().toISOString(), appliance: { fqdn: 'analyse.exemple.test', version: '1.4.4' } }))
    admin = await h.login('oauth-admin', 'admin')
    operator = await h.login('oauth-operator', 'operator')
    viewer = await h.login('oauth-viewer', 'viewer')
    ids.alpha = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('alpha', 'alpha', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`))[0]!.id
    ids.hidden = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out)
       VALUES ('cache', 'cache', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), true) RETURNING id`))[0]!.id

    const app = createApp()
    app.use(defineEventHandler((event) => {
      event.context.clientAddress = getHeader(event, 'x-real-ip')
    }))
    app.use(wellKnown)
    const router = createRouter()
    router.post('/mcp', mcpRoute)
    router.get('/oauth/authorize', authorizeRoute)
    router.post('/oauth/token', tokenRoute)
    router.post('/oauth/register', registerRoute)
    router.post('/oauth/revoke', revokeRoute)
    app.use(router)
    const handler = toWebHandler(app)
    fetchApp = (path, init = {}) => {
      const headers = new Headers(init.headers)
      if (!headers.has('host')) headers.set('host', 'analyse.exemple.test')
      headers.set('x-real-ip', IP)
      return handler(new Request(`${BASE}${path}`, { ...init, headers }))
    }
  }, 60_000)

  afterAll(async () => {
    setCimdFetcher(null)
    await h?.close()
  })

  beforeEach(() => {
    for (const l of [authorizeLimiter, tokenLimiter, registerLimiter, revokeLimiter, badMcpTokenLimiter]) l.reset(IP)
  })
  afterEach(() => setCimdFetcher(null))

  it('métadonnées : ressource protégée (RFC 9728) et serveur d\'autorisation (RFC 8414)', async () => {
    for (const path of ['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource']) {
      const r = await fetchApp(path)
      expect(r.status).toBe(200)
      expect(await json(r)).toMatchObject({ resource: ENDPOINT, authorization_servers: [BASE], scopes_supported: ['read', 'scan', 'exception:request'] })
    }
    const r = await fetchApp('/.well-known/oauth-authorization-server')
    const m = await json(r)
    expect(m).toMatchObject({
      issuer: BASE,
      authorization_endpoint: `${BASE}/oauth/authorize`,
      token_endpoint: `${BASE}/oauth/token`,
      registration_endpoint: `${BASE}/oauth/register`,
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    })
    expect((await fetchApp('/.well-known/oauth-authorization-server', { method: 'POST' })).status).toBe(405)
    // Le point MCP indique où trouver les métadonnées.
    const u = await mcp('')
    expect(u.status).toBe(401)
    expect(u.headers.get('www-authenticate')).toContain(`resource_metadata="${BASE}/.well-known/oauth-protected-resource/mcp"`)
    expect(u.headers.get('www-authenticate')).toContain('scope="read"')
  })

  it('parcours complet avec Claude Code : consentement, code, jetons, appel MCP, rotation', async () => {
    const { verifier, challenge } = pkce()
    const loc = await authorize({ response_type: 'code', client_id: CLAUDE_CODE_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256', state: 'xyz', scope: 'read scan offline_access', resource: ENDPOINT })
    const requestId = loc.searchParams.get('request')!
    expect(requestId).toMatch(/^[0-9a-f-]{36}$/)
    const view = await h.call(`/api/oauth/requests/${requestId}`, { client: operator })
    expect(view.status).toBe(200)
    expect(view.data.item).toMatchObject({ client_name: 'Claude Code', client_kind: 'builtin', client_host: 'claude.ai', redirect_host: 'localhost:3118', redirect_loopback: true, scopes: ['read', 'scan'] })
    expect(view.data.role).toBe('operator')
    // Sans session : la page de consentement demande la connexion.
    expect((await h.call(`/api/oauth/requests/${requestId}`)).status).toBe(401)

    const d = await h.call(`/api/oauth/requests/${requestId}/decision`, { method: 'POST', client: operator, json: { approve: true, scopes: ['read', 'scan'], project_ids: [ids.alpha], days: 7 } })
    expect(d.status).toBe(200)
    const back = new URL(d.data.redirect as string)
    expect(`${back.origin}${back.pathname}`).toBe('http://localhost:3118/callback')
    expect(back.searchParams.get('state')).toBe('xyz')
    expect(back.searchParams.get('iss')).toBe(BASE)
    const code = back.searchParams.get('code')!
    // Une demande déjà tranchée ne se montre plus.
    expect((await h.call(`/api/oauth/requests/${requestId}`, { client: operator })).status).toBe(404)
    // Le code n'est gardé que par son empreinte.
    expect((await q('SELECT 1 FROM mcp_oauth_requests WHERE code_hash = $1', [code])).length).toBe(0)

    const t = await fetchApp('/oauth/token', form({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: CLAUDE_CODE_CLIENT_ID, code_verifier: verifier, resource: ENDPOINT }))
    expect(t.headers.get('cache-control')).toBe('no-store')
    const tokens = await json(t)
    expect(t.status).toBe(200)
    expect(tokens).toMatchObject({ token_type: 'Bearer', scope: 'read scan' })
    expect(tokens.access_token).toMatch(/^sco_[A-Za-z0-9]{40}$/)
    expect(tokens.refresh_token).toMatch(/^scr_[A-Za-z0-9]{40}$/)
    expect(tokens.expires_in).toBeGreaterThan(3500)
    expect(tokens.expires_in).toBeLessThanOrEqual(3600)

    const init = await mcp(tokens.access_token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: LEGACY_VERSIONS[0], capabilities: {}, clientInfo: { name: 'test', version: '1' } } })
    expect(init.status).toBe(200)
    const list = await mcp(tokens.access_token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_projects', arguments: {} } })
    expect(list.status).toBe(200)
    const listed = JSON.stringify(list.data)
    expect(listed).toContain('alpha')
    expect(listed).not.toContain('cache')

    // L'autorisation figure parmi les jetons, de type « oauth ».
    const mine = await h.call('/api/account/mcp-tokens', { client: operator })
    const grant = (mine.data.items as Json[]).find(i => i.kind === 'oauth' && i.state === 'active')!
    expect(grant).toMatchObject({ name: 'Claude Code', client_id: CLAUDE_CODE_CLIENT_ID, scopes: ['read', 'scan'], project_ids: [ids.alpha] })
    expect(grant.prefix).toMatch(/^sco_/)
    const audit = await q<{ action: string }>(`SELECT action FROM audit_log WHERE action LIKE 'mcp.oauth-%' ORDER BY id`)
    expect(audit.map(a => a.action)).toEqual(expect.arrayContaining(['mcp.oauth-authorize', 'mcp.oauth-token']))

    // Rotation : un nouveau couple, l'ancien jeton de rafraîchissement ne sert qu'une fois.
    const r1 = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID, resource: ENDPOINT }))
    const t1 = await json(r1)
    expect(r1.status).toBe(200)
    expect(t1.refresh_token).not.toBe(tokens.refresh_token)
    expect((await mcp(t1.access_token)).status).toBe(200)
    // Réutilisation (vol probable) : toute l'autorisation tombe.
    const reuse = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID }))
    expect(reuse.status).toBe(400)
    expect(await json(reuse)).toMatchObject({ error: 'invalid_grant' })
    const after = await mcp(t1.access_token)
    expect(after.status).toBe(401)
    expect(after.data.error).toBe('E_TOKEN_INVALID')
    const r2 = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: t1.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID }))
    expect(r2.status).toBe(400)
    expect((await q<{ revoked: boolean }>('SELECT revoked_at IS NOT NULL AS revoked FROM mcp_tokens WHERE id = $1', [grant.id]))[0]!.revoked).toBe(true)
  })

  it('code rejoué : refusé, et l\'autorisation qu\'il a créée est révoquée', async () => {
    const f = await fullFlow(operator)
    expect((await mcp(f.tokens.access_token)).status).toBe(200)
    const again = await fetchApp('/oauth/token', form({ grant_type: 'authorization_code', code: f.code, redirect_uri: f.redirect, client_id: f.clientId, code_verifier: f.verifier }))
    expect(again.status).toBe(400)
    expect(await json(again)).toMatchObject({ error: 'invalid_grant' })
    expect((await mcp(f.tokens.access_token)).status).toBe(401)
  })

  it('échange refusé : mauvais vérificateur, autre client, autre adresse, autre audience, code inconnu', async () => {
    const run = async (mutate: (p: Record<string, string>) => void, expected: string) => {
      const { verifier, challenge } = pkce()
      const loc = await authorize({ response_type: 'code', client_id: CLAUDE_CODE_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256' })
      const d = await h.call(`/api/oauth/requests/${loc.searchParams.get('request')}/decision`, { method: 'POST', client: operator, json: { approve: true } })
      const p: Record<string, string> = { grant_type: 'authorization_code', code: new URL(d.data.redirect as string).searchParams.get('code')!, redirect_uri: REDIRECT, client_id: CLAUDE_CODE_CLIENT_ID, code_verifier: verifier }
      mutate(p)
      const r = await fetchApp('/oauth/token', form(p))
      expect(r.status).toBe(400)
      expect((await json(r)).error).toBe(expected)
    }
    await run((p) => {
      p.code_verifier = b64url(randomBytes(32))
    }, 'invalid_grant')
    await run((p) => {
      p.redirect_uri = 'http://localhost:4000/callback'
    }, 'invalid_grant')
    await run((p) => {
      p.client_id = 'https://autre.exemple.test/client.json'
    }, 'invalid_grant')
    await run((p) => {
      p.resource = 'https://autre.exemple.test/mcp'
    }, 'invalid_target')
    await run((p) => {
      p.code = 'inconnu'
    }, 'invalid_grant')
    const unsupported = await fetchApp('/oauth/token', form({ grant_type: 'password', username: 'x', password: 'y' }))
    expect((await json(unsupported)).error).toBe('unsupported_grant_type')
    const notForm = await fetchApp('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
    expect((await json(notForm)).error).toBe('invalid_request')
    const repeated = await fetchApp('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=refresh_token&grant_type=authorization_code' })
    expect((await json(repeated)).error).toBe('invalid_request')
    const repeatedEmpty = await fetchApp('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=authorization_code&code=&code=x' })
    expect((await json(repeatedEmpty)).error).toBe('invalid_request')
  })

  it('demande refusée : adresse non enregistrée (jamais de redirection), PKCE absent, audience, portée inconnue', async () => {
    const { challenge } = pkce()
    const base = { response_type: 'code', client_id: CLAUDE_CODE_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256' }
    // Adresse de retour étrangère : erreur affichée dans la console, pas de redirection.
    let loc = await authorize({ ...base, redirect_uri: 'https://attaquant.exemple.test/cb' })
    expect(`${loc.pathname}${loc.search}`).toBe('/oauth/consent?error=E_OAUTH_REQUEST')
    loc = await authorize({ ...base, client_id: 'inconnu' })
    expect(`${loc.pathname}${loc.search}`).toBe('/oauth/consent?error=E_OAUTH_CLIENT')
    // Le reste revient au client, avec state et iss.
    loc = await authorize({ ...base, code_challenge_method: 'plain', state: 's1' })
    expect(loc.origin).toBe('http://localhost:3118')
    expect(loc.searchParams.get('error')).toBe('invalid_request')
    expect(loc.searchParams.get('state')).toBe('s1')
    expect(loc.searchParams.get('iss')).toBe(BASE)
    loc = await authorize({ ...base, resource: 'https://autre.exemple.test/mcp' })
    expect(loc.searchParams.get('error')).toBe('invalid_target')
    loc = await authorize({ ...base, scope: 'read admin' })
    expect(loc.searchParams.get('error')).toBe('invalid_scope')
    loc = await authorize({ ...base, response_type: 'token' })
    expect(loc.searchParams.get('error')).toBe('unsupported_response_type')
    // Ressource avec « / » final et casse différente : la même.
    loc = await authorize({ ...base, resource: 'https://ANALYSE.exemple.test/mcp/' })
    expect(loc.pathname).toBe('/oauth/consent')
    // Paramètre répété.
    const r = await fetchApp(`/oauth/authorize?${new URLSearchParams(base)}&state=a&state=b`)
    expect(r.headers.get('location')).toBe('/oauth/consent?error=E_OAUTH_REQUEST')
  })

  it('consentement : un lecteur n\'accorde que la lecture ; refus renvoyé au client ; projet « aucun envoi à l\'IA » refusé', async () => {
    const { challenge } = pkce()
    const start = async () => (await authorize({ response_type: 'code', client_id: CLAUDE_CODE_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256', state: 'st' })).searchParams.get('request')!
    let id = await start()
    expect((await h.call(`/api/oauth/requests/${id}`, { client: viewer })).data.role).toBe('viewer')
    let d = await h.call(`/api/oauth/requests/${id}/decision`, { method: 'POST', client: viewer, json: { approve: true, scopes: ['read', 'scan'] } })
    expect(d.status).toBe(400)
    expect(d.data.data?.reason ?? d.data.reason).toBe('E_MCP_SCOPE')
    d = await h.call(`/api/oauth/requests/${id}/decision`, { method: 'POST', client: viewer, json: { approve: true, project_ids: [ids.hidden] } })
    expect(d.data.data?.reason ?? d.data.reason).toBe('E_MCP_PROJECT')
    d = await h.call(`/api/oauth/requests/${id}/decision`, { method: 'POST', client: viewer, json: { approve: false } })
    expect(d.status).toBe(200)
    const back = new URL(d.data.redirect as string)
    expect(back.searchParams.get('error')).toBe('access_denied')
    expect(back.searchParams.get('state')).toBe('st')
    expect(back.searchParams.get('code')).toBeNull()
    expect((await h.call(`/api/oauth/requests/${id}/decision`, { method: 'POST', client: viewer, json: { approve: true } })).status).toBe(404)
    // Durée bornée à 90 jours.
    id = await start()
    expect((await h.call(`/api/oauth/requests/${id}/decision`, { method: 'POST', client: viewer, json: { approve: true, days: 91 } })).status).toBe(400)
    // Lecteur accordé : lecture seule.
    const f = await fullFlow(viewer)
    expect(f.tokens.scope).toBe('read')
  })

  it('une autorisation par client : la nouvelle remplace l\'ancienne ; révocation par la console', async () => {
    const a = await fullFlow(admin)
    const b = await fullFlow(admin)
    expect((await mcp(a.tokens.access_token)).data.error).toBe('E_TOKEN_REVOKED')
    expect((await mcp(b.tokens.access_token)).status).toBe(200)
    // Administrateur : rôle plafonné à operator, comme les jetons personnels.
    const grants = await q<{ id: string }>(`SELECT id::text FROM mcp_tokens WHERE kind = 'oauth' AND revoked_at IS NULL AND user_id = (SELECT id FROM users WHERE username = 'oauth-admin')`)
    expect(grants.length).toBe(1)
    const del = await h.call(`/api/account/mcp-tokens/${grants[0]!.id}`, { method: 'DELETE', client: admin })
    expect(del.status).toBe(200)
    expect((await mcp(b.tokens.access_token)).data.error).toBe('E_TOKEN_REVOKED')
    const refresh = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: b.tokens.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID }))
    expect((await json(refresh)).error).toBe('invalid_grant')
  })

  it('révocation par le client (RFC 7009) : 200, même pour un jeton inconnu', async () => {
    const f = await fullFlow(operator)
    let r = await fetchApp('/oauth/revoke', form({ token: f.tokens.refresh_token, client_id: 'https://autre.exemple.test/c.json' }))
    expect(r.status).toBe(200)
    expect((await mcp(f.tokens.access_token)).status).toBe(200)
    r = await fetchApp('/oauth/revoke', form({ token: f.tokens.refresh_token }))
    expect(r.status).toBe(200)
    expect((await mcp(f.tokens.access_token)).status).toBe(401)
    expect((await fetchApp('/oauth/revoke', form({ token: 'n_importe_quoi' }))).status).toBe(200)
  })

  it('enregistrement dynamique (RFC 7591) : client public, adresses HTTPS ou bouclage seulement', async () => {
    const reg = async (body: unknown) => {
      const r = await fetchApp('/oauth/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      return { status: r.status, data: await json(r) }
    }
    expect((await reg({ redirect_uris: ['http://client.exemple.test/cb'] })).data.error).toBe('invalid_redirect_uri')
    expect((await reg({ redirect_uris: ['monapp://cb'] })).data.error).toBe('invalid_redirect_uri')
    expect((await reg({ redirect_uris: [] })).data.error).toBe('invalid_client_metadata')
    expect((await reg({ redirect_uris: ['https://client.exemple.test/cb'], grant_types: ['client_credentials'] })).data.error).toBe('invalid_client_metadata')
    const ok = await reg({ redirect_uris: ['https://client.exemple.test/cb'], client_name: 'Outil\u202E maison', token_endpoint_auth_method: 'client_secret_basic' })
    expect(ok.status).toBe(201)
    expect(ok.data).toMatchObject({ client_name: 'Outil maison', token_endpoint_auth_method: 'none', redirect_uris: ['https://client.exemple.test/cb'] })
    expect(ok.data.client_id).toMatch(/^scc_[A-Za-z0-9]{32}$/)
    expect(ok.data.client_secret).toBeUndefined()

    const { challenge } = pkce()
    const loc = await authorize({ response_type: 'code', client_id: ok.data.client_id, redirect_uri: 'https://client.exemple.test/cb', code_challenge: challenge, code_challenge_method: 'S256' })
    const view = await h.call(`/api/oauth/requests/${loc.searchParams.get('request')}`, { client: operator })
    expect(view.data.item).toMatchObject({ client_kind: 'dcr', client_host: null, client_name: 'Outil maison', redirect_host: 'client.exemple.test', redirect_loopback: false })
    const f = await fullFlow(operator, { clientId: ok.data.client_id, redirect: 'https://client.exemple.test/cb' })
    expect((await mcp(f.tokens.access_token)).status).toBe(200)
    // Le port n'est libre que pour l'adresse de bouclage.
    const bad = await authorize({ response_type: 'code', client_id: ok.data.client_id, redirect_uri: 'https://client.exemple.test:8443/cb', code_challenge: challenge, code_challenge_method: 'S256' })
    expect(bad.search).toBe('?error=E_OAUTH_REQUEST')
  })

  it('document de métadonnées (CIMD) : vérifié, gardé 24 heures, copie gardée si injoignable', async () => {
    const id = 'https://outil.exemple.test/oauth/client.json'
    let calls = 0
    let doc: Record<string, unknown> = { client_id: id, client_name: 'Outil MCP', redirect_uris: ['http://127.0.0.1/cb'] }
    setCimdFetcher(async (url) => {
      calls++
      expect(url.toString()).toBe(id)
      return { status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(doc) }
    })
    const { challenge } = pkce()
    const go = (clientId = id) => authorize({ response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:50000/cb', code_challenge: challenge, code_challenge_method: 'S256' })
    // client_id du document différent de son adresse : refusé.
    doc = { ...doc, client_id: 'https://ailleurs.exemple.test/c.json' }
    expect((await go()).search).toBe('?error=E_OAUTH_CLIENT')
    doc = { ...doc, client_id: id, token_endpoint_auth_method: 'private_key_jwt' }
    expect((await go()).search).toBe('?error=E_OAUTH_CLIENT')
    doc = { client_id: id, client_name: 'Outil MCP', redirect_uris: ['http://127.0.0.1/cb'] }
    const loc = await go()
    expect(loc.pathname).toBe('/oauth/consent')
    const view = await h.call(`/api/oauth/requests/${loc.searchParams.get('request')}`, { client: operator })
    expect(view.data.item).toMatchObject({ client_kind: 'cimd', client_host: 'outil.exemple.test', client_name: 'Outil MCP' })
    const before = calls
    await go()
    expect(calls).toBe(before)
    // Copie périmée et document injoignable : la copie sert encore.
    await q(`UPDATE mcp_oauth_clients SET fetched_at = now() - interval '2 days' WHERE client_id = $1`, [id])
    setCimdFetcher(async () => {
      throw new Error('ECONNREFUSED')
    })
    expect((await go()).pathname).toBe('/oauth/consent')
    // Plafond des documents gardés : un nouveau client est refusé, les clients connus passent.
    setCimdFetcher(async u => ({ status: 200, contentType: 'application/json', body: JSON.stringify({ client_id: u.toString(), redirect_uris: ['http://127.0.0.1/cb'] }) }))
    await q(`INSERT INTO mcp_oauth_clients (client_id, kind, client_name, redirect_uris)
             SELECT 'https://plein.exemple.test/c' || g, 'cimd', 'x', ARRAY['http://127.0.0.1/cb'] FROM generate_series(1, 1000) g`)
    expect((await go('https://nouveau.exemple.test/c.json')).search).toBe('?error=E_OAUTH_CLIENT')
    expect((await go()).pathname).toBe('/oauth/consent')
    await q(`DELETE FROM mcp_oauth_clients WHERE client_id LIKE 'https://plein.exemple.test/%'`)
    // client_id en HTTP, sans chemin ou vers une adresse privée : jamais téléchargé.
    for (const bad of ['http://outil.exemple.test/c.json', 'https://outil.exemple.test/', 'https://10.0.0.1/c.json', 'https://localhost/c.json']) {
      expect((await go(bad)).search).toBe('?error=E_OAUTH_CLIENT')
    }
  })

  it('interrupteur global : métadonnées 404, demande et jetons refusés', async () => {
    const f = await fullFlow(operator)
    await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { enabled: false } })
    try {
      expect((await fetchApp('/.well-known/oauth-authorization-server')).status).toBe(404)
      const { challenge } = pkce()
      const loc = await authorize({ response_type: 'code', client_id: CLAUDE_CODE_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256' })
      expect(loc.search).toBe('?error=E_MCP_DISABLED')
      const r = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: f.tokens.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID }))
      expect(r.status).toBe(403)
      expect((await mcp(f.tokens.access_token)).status).toBe(403)
    }
    finally {
      await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { enabled: true } })
    }
  })

  it('tunnel de Claude Enterprise : seconde audience, ressource annoncée sous le nom du tunnel', async () => {
    const TUNNEL = 'https://scanoria.abc123.tunnel.exemple.test/mcp'
    expect((await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { tunnel_url: 'http://scanoria.exemple.test/mcp' } })).status).toBe(400)
    expect((await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { tunnel_url: 'https://scanoria.exemple.test:8443/mcp' } })).status).toBe(400)
    expect((await h.call('/api/system/mcp', { method: 'PATCH', client: operator, json: { tunnel_url: TUNNEL } })).status).toBe(403)
    const set = await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { tunnel_url: TUNNEL.toUpperCase().replace('HTTPS://', 'https://').replace('/MCP', '/mcp') } })
    expect(set.status).toBe(200)
    expect(set.data).toEqual({ enabled: true, tunnel_url: TUNNEL })
    // L'interrupteur seul ne retire pas le tunnel.
    expect((await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { enabled: true } })).data.tunnel_url).toBe(TUNNEL)
    try {
      const viaTunnel = await fetchApp('/.well-known/oauth-protected-resource/mcp', { headers: { host: 'scanoria.abc123.tunnel.exemple.test' } })
      expect(await json(viaTunnel)).toMatchObject({ resource: TUNNEL, authorization_servers: [BASE] })
      const local = await fetchApp('/.well-known/oauth-protected-resource/mcp')
      expect((await json(local)).resource).toBe(ENDPOINT)
      // Parcours complet avec l'audience du tunnel (adresse de retour de claude.ai, client enregistré).
      const reg = await fetchApp('/oauth/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'Claude', redirect_uris: ['https://claude.exemple.test/api/mcp/auth_callback'] }) })
      const clientId = (await json(reg)).client_id as string
      const { verifier, challenge } = pkce()
      const loc = await authorize({ response_type: 'code', client_id: clientId, redirect_uri: 'https://claude.exemple.test/api/mcp/auth_callback', code_challenge: challenge, code_challenge_method: 'S256', resource: TUNNEL })
      expect(loc.pathname).toBe('/oauth/consent')
      const d = await h.call(`/api/oauth/requests/${loc.searchParams.get('request')}/decision`, { method: 'POST', client: operator, json: { approve: true } })
      const back = new URL(d.data.redirect as string)
      expect(back.searchParams.get('iss')).toBe(BASE)
      const t = await fetchApp('/oauth/token', form({ grant_type: 'authorization_code', code: back.searchParams.get('code')!, redirect_uri: 'https://claude.exemple.test/api/mcp/auth_callback', client_id: clientId, code_verifier: verifier, resource: TUNNEL }))
      expect(t.status).toBe(200)
      expect((await mcp((await json(t)).access_token as string)).status).toBe(200)
    }
    finally {
      expect((await h.call('/api/system/mcp', { method: 'PATCH', client: admin, json: { tunnel_url: null } })).data.tunnel_url).toBeNull()
    }
    const { challenge } = pkce()
    const refused = await authorize({ response_type: 'code', client_id: CLAUDE_CODE_CLIENT_ID, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256', resource: TUNNEL })
    expect(refused.searchParams.get('error')).toBe('invalid_target')
  })

  it('jeton d\'accès expiré ; compte désactivé ; purge', async () => {
    const f = await fullFlow(operator)
    await q(`UPDATE mcp_oauth_tokens SET expires_at = now() - interval '1 second' WHERE kind = 'access' AND grant_id = (SELECT grant_id FROM mcp_oauth_requests WHERE id = $1)`, [f.requestId])
    expect((await mcp(f.tokens.access_token)).data.error).toBe('E_TOKEN_EXPIRED')
    const r = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: f.tokens.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID }))
    const t = await json(r)
    expect(r.status).toBe(200)
    expect((await mcp(t.access_token)).status).toBe(200)
    mcpTokenLimiter.reset('')
    await q(`UPDATE users SET is_active = false WHERE username = 'oauth-operator'`)
    try {
      expect((await mcp(t.access_token)).data.error).toBe('E_ACCOUNT_UNUSABLE')
      const again = await fetchApp('/oauth/token', form({ grant_type: 'refresh_token', refresh_token: t.refresh_token, client_id: CLAUDE_CODE_CLIENT_ID }))
      expect((await json(again)).error).toBe('invalid_grant')
    }
    finally {
      await q(`UPDATE users SET is_active = true WHERE username = 'oauth-operator'`)
    }
    await q(`UPDATE mcp_oauth_requests SET expires_at = now() - interval '2 days'`)
    await purgeOAuth(h.db.pool, true)
    expect((await q('SELECT 1 FROM mcp_oauth_requests')).length).toBe(0)
    expect((await q(`SELECT 1 FROM mcp_oauth_tokens WHERE expires_at < now()`)).length).toBe(0)
  })
})
