// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Connexion unique des modules (1.0, chantier B, contrat 56) contre PostgreSQL :
// droits, fournisseur OIDC requis, client public exigé, demande déposée avec le
// seul identifiant du module, réglage enregistré sans écraser les autres, audit,
// « plus tard », passe de cohérence (fournisseur retiré ou changé, module
// réinstallé), alerte de retour au compte local, aucun secret dans l'API.

import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig, type ConsoleConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import type { Role } from '#shared/schemas'
import { ssoReconcile } from '../../server/sso/service'
import ssoGet from '../../server/api/catalog/modules/[id]/sso.get'
import ssoPost from '../../server/api/catalog/modules/[id]/sso.post'

const notified = vi.hoisted(() => [] as { event: string, dedupKey: string, data: Record<string, unknown> }[])
vi.mock('../../server/notify', async (orig) => {
  const real = await orig<typeof import('../../server/notify')>()
  return { ...real, notify: vi.fn(async (_db: unknown, input: { event: string, dedupKey: string, data: Record<string, unknown> }) => {
    notified.push(input)
    return 1
  }) }
})

const SECRET = `sso-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`

describe.skipIf(!DATABASE_URL)('connexion unique des modules (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let cfg: ConsoleConfig
  let server: Server
  let base: string
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }

  const call = (method: string, path: string, role: Role | null, body?: unknown) => fetch(`${base}${path}`, {
    method,
    headers: { ...(role ? { 'x-test-role': role } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const json = async <T = Record<string, unknown>>(res: Response) => await res.json() as T
  const writeModules = (mods: { id: string, enabled?: boolean, status?: string }[]) => writeFile(join(root, 'modules.json'), JSON.stringify({
    modules: mods.map(m => ({
      id: m.id, version: '1.0.0', type: 'service', status: m.status ?? 'healthy', enabled: m.enabled ?? true,
      installed_at: '2026-11-29T08:00:00Z', options: {}, testbed: null,
      route: { hostname: `${m.id === 'dependency-track' ? 'dtrack' : m.id}.analyse.exemple.test`, url: `https://${m.id === 'dependency-track' ? 'dtrack' : m.id}.analyse.exemple.test` },
    })),
    operations: [], feeds: [],
  }))
  const writeStatus = (modules: Record<string, unknown>) => writeFile(join(root, 'sso-status.json'), JSON.stringify({ version: 1, modules }))
  const requests = async () => (await db.pool.query<{ id: string, params: Record<string, unknown>, status: string, requested_by: number | null }>(
    `SELECT id::text, params, status, requested_by FROM helper_requests WHERE type = 'configure-service-sso' ORDER BY created_at`)).rows
  const clearRequests = () => db.pool.query(`UPDATE helper_requests SET status = 'ok', finished_at = now() WHERE type = 'configure-service-sso'`)
  const setting = async () => (await db.pool.query<{ value: Record<string, unknown> }>(`SELECT value FROM appliance_settings WHERE key = 'sso.modules'`)).rows[0]?.value
  let providerId = ''
  const addProvider = async (opts: { confidential?: boolean } = {}) => {
    // Secret client « chiffré » factice : la console ne doit jamais le relire pour un module.
    const cred = opts.confidential
      ? (await db.pool.query<{ id: string }>(`INSERT INTO credentials (kind, secret_enc, hint) VALUES ('idp-secret', $1, '…') RETURNING id`, [Buffer.from(SECRET)])).rows[0]!.id
      : null
    const { rows } = await db.pool.query<{ id: string }>(
      `INSERT INTO auth_providers (kind, name, config, credential_id, group_roles, enabled)
       VALUES ('oidc', 'entreprise', $1, $2, $3, true) RETURNING id`,
      [JSON.stringify({ issuer: 'https://idp.exemple.test/realms/scanoria', client_id: 'scanoria-console', groups_claim: 'groups' }), cred,
        JSON.stringify([{ group: 'admins', role: 'admin' }, { group: 'dev', role: 'viewer' }])],
    )
    providerId = rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-sso-'))
    for (const d of ['requests/incoming', 'requests/tmp', 'uploads', 'catalog']) await mkdir(join(root, d), { recursive: true })
    await writeFile(join(root, 'VERSION'), '1.0.0\n')
    await writeFile(join(root, 'catalog/catalog-index.json'), JSON.stringify({ schema: 1, version: 33, generated_at: '2026-11-29T08:00:00Z', packs: [], modules: [] }))
    await writeModules([{ id: 'dependency-track' }, { id: 'sonarqube' }])
    cfg = loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests'), NUXT_UPLOADS_DIR: join(root, 'uploads'),
      NUXT_STATE_FILE: join(root, 'state.json'), NUXT_VERSION_FILE: join(root, 'VERSION'),
      NUXT_CATALOG_INDEX_FILE: join(root, 'catalog/catalog-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'modules.json'),
      NUXT_SSO_STATUS_FILE: join(root, 'sso-status.json'),
    })
    setConfig(cfg)
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/catalog/modules/:id/sso', ssoGet)
    router.post('/api/catalog/modules/:id/sso', ssoPost)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  beforeEach(async () => {
    notified.length = 0
    await clearRequests()
  })

  it('droits : lecture pour tous, changement pour l\'administrateur seul', async () => {
    expect((await call('GET', '/api/catalog/modules/dependency-track/sso', null)).status).toBe(401)
    expect((await call('GET', '/api/catalog/modules/dependency-track/sso', 'viewer')).status).toBe(200)
    for (const role of ['viewer', 'operator'] as const) {
      expect((await call('POST', '/api/catalog/modules/dependency-track/sso', role, { enabled: true })).status).toBe(403)
    }
    expect((await call('GET', '/api/catalog/modules/inconnu/sso', 'viewer')).status).toBe(404)
    expect((await call('GET', '/api/catalog/modules/..%2Fetc/sso', 'viewer')).status).toBe(404)
  })

  it('sans fournisseur OIDC actif : rien n\'est proposé ni déposé', async () => {
    const v = await json(await call('GET', '/api/catalog/modules/dependency-track/sso', 'admin'))
    expect(v).toMatchObject({ supported: true, state: 'disabled', provider: null, proposed: false, local_admin_kept: true })
    const r = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: true })
    expect(r.status).toBe(409)
    expect((await json(r)).data).toMatchObject({ code: 'E_SSO_PROVIDER' })
    expect(await requests()).toHaveLength(0)
  })

  it('module sans OIDC : refusé, raison affichée', async () => {
    const v = await json(await call('GET', '/api/catalog/modules/sonarqube/sso', 'admin'))
    expect(v).toMatchObject({ supported: false, state: 'unsupported', unsupported_reason: 'community-no-oidc' })
    const r = await call('POST', '/api/catalog/modules/sonarqube/sso', 'admin', { enabled: true })
    expect(r.status).toBe(409)
    expect((await json(r)).data).toMatchObject({ code: 'E_SSO_UNSUPPORTED' })
  })

  it('client confidentiel : un client public propre au module est exigé ; aucun secret dans l\'API', async () => {
    await addProvider({ confidential: true })
    const v = await call('GET', '/api/catalog/modules/dependency-track/sso', 'admin')
    const text = await v.text()
    expect(text).not.toContain(SECRET)
    expect(JSON.parse(text)).toMatchObject({ proposed: true, provider: { name: 'entreprise', public: false }, effective_client_id: null })
    const r = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: true })
    expect(r.status).toBe(400)
    expect((await json(r)).data).toMatchObject({ code: 'E_SSO_CLIENT' })
    expect((await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: true, client_secret: SECRET })).status).toBe(400)
    expect(await requests()).toHaveLength(0)
  })

  it('activation : réglage enregistré, demande au seul identifiant, audit sans secret', async () => {
    await db.pool.query(`INSERT INTO appliance_settings (key, value) VALUES ('sso.modules', '{"autre": {"x": 1}}')
                         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
    const r = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: true, client_id: 'scanoria-dtrack' })
    expect(r.status).toBe(202)
    const out = await json<{ request_id: string }>(r)
    const reqs = await requests()
    expect(reqs).toHaveLength(1)
    expect(reqs[0]).toMatchObject({ id: out.request_id, params: { module_id: 'dependency-track' }, requested_by: String(users.admin) })
    const files = await readdir(join(root, 'requests/incoming'))
    const body = JSON.parse(await readFile(join(root, 'requests/incoming', files.find(f => f.includes(out.request_id))!), 'utf8'))
    expect(body).toMatchObject({ type: 'configure-service-sso', params: { module_id: 'dependency-track' } })
    expect(Object.keys(body.params)).toEqual(['module_id'])
    expect(await setting()).toEqual({ 'autre': { x: 1 }, 'dependency-track': { enabled: true, client_id: 'scanoria-dtrack', declined: false } })
    const audit = (await db.pool.query<{ action: string, details: Record<string, unknown> }>(
      `SELECT action, details FROM audit_log WHERE action LIKE 'sso.%' ORDER BY id DESC LIMIT 1`)).rows[0]
    expect(audit).toMatchObject({ action: 'sso.module.enable' })
    expect(JSON.stringify(audit)).not.toContain(SECRET)
    // Une seule demande à la fois.
    const again = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: false })
    expect(again.status).toBe(409)
    expect((await json(again)).data).toMatchObject({ code: 'E_HELPER_BUSY' })
  })

  it('état publié par le helper : actif, erreur ; lecteur sans détails', async () => {
    await writeStatus({ 'dependency-track': { state: 'active', provider_id: providerId, issuer: 'https://idp.exemple.test/realms/scanoria', client_id: 'scanoria-dtrack', applied_at: new Date(Date.now() + 60_000).toISOString(), at: new Date().toISOString() } })
    const a = await json(await call('GET', '/api/catalog/modules/dependency-track/sso', 'admin'))
    expect(a).toMatchObject({ state: 'active', issuer: 'https://idp.exemple.test/realms/scanoria', redirect_uri: 'https://dtrack.analyse.exemple.test/static/oidc-callback.html' })
    const v = await json(await call('GET', '/api/catalog/modules/dependency-track/sso', 'viewer'))
    expect(v).toMatchObject({ state: 'active', issuer: null, client_id: null, redirect_uri: null })
    // Rien à rejouer : l'état correspond au fournisseur.
    expect(await ssoReconcile(db.pool, cfg)).toEqual([])
  })

  it('fournisseur changé ou retiré : demande rejouée par le système ; retour signalé', async () => {
    await db.pool.query(`UPDATE auth_providers SET updated_at = now() + interval '1 hour' WHERE id = $1`, [providerId])
    expect(await ssoReconcile(db.pool, cfg)).toEqual(['dependency-track'])
    const reqs = await requests()
    expect(reqs.at(-1)).toMatchObject({ params: { module_id: 'dependency-track' }, requested_by: null })
    // Une demande en attente : pas de doublon.
    expect(await ssoReconcile(db.pool, cfg)).toEqual([])
    await clearRequests()
    await db.pool.query(`UPDATE auth_providers SET enabled = false WHERE id = $1`, [providerId])
    expect(await ssoReconcile(db.pool, cfg)).toEqual(['dependency-track'])
    await clearRequests()
    await writeStatus({ 'dependency-track': { state: 'disabled', reason: 'provider-removed', reverted: true, at: '2026-11-30T08:00:00Z' } })
    expect(await ssoReconcile(db.pool, cfg)).toEqual([])
    expect(notified.map(n => n.event)).toEqual(['appliance.alert'])
    expect(notified[0]!.dedupKey).toContain('sso-reverted:dependency-track')
    const v = await json(await call('GET', '/api/catalog/modules/dependency-track/sso', 'admin'))
    expect(v).toMatchObject({ state: 'disabled', reverted: true, provider: null })
  })

  it('module réinstallé : rejoué ; « plus tard » sans demande ; désactivation', async () => {
    await db.pool.query(`UPDATE auth_providers SET enabled = true WHERE id = $1`, [providerId])
    await writeStatus({})
    expect(await ssoReconcile(db.pool, cfg)).toEqual(['dependency-track'])
    await clearRequests()
    // Désactivation voulue : demande déposée (la configuration doit être retirée).
    const off = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: false })
    expect(off.status).toBe(202)
    await clearRequests()
    // « Plus tard » quand rien n'est actif : réglage seul, aucune demande.
    await db.pool.query(`UPDATE appliance_settings SET value = value - 'dependency-track' WHERE key = 'sso.modules'`)
    const later = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: false, declined: true })
    expect(later.status).toBe(200)
    expect((await json(later)).request_id).toBeNull()
    expect(await requests()).toSatisfy((rows: { status: string }[]) => rows.every(r => r.status === 'ok'))
    expect((await json(await call('GET', '/api/catalog/modules/dependency-track/sso', 'admin'))).proposed).toBe(false)
  })

  it('module arrêté : aucun changement possible', async () => {
    await writeModules([{ id: 'dependency-track', enabled: false, status: 'disabled' }])
    const r = await call('POST', '/api/catalog/modules/dependency-track/sso', 'admin', { enabled: true, client_id: 'scanoria-dtrack' })
    expect(r.status).toBe(409)
    expect((await json(r)).data).toMatchObject({ code: 'E_PRECONDITION' })
    expect((await json(await call('GET', '/api/catalog/modules/dependency-track/sso', 'viewer'))).state).toBe('unavailable')
  })
})
