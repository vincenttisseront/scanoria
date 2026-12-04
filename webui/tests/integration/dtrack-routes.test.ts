// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pilotage de Dependency-Track depuis la console (1.1) contre PostgreSQL :
// droits, état publié relu et rattaché aux projets Scanoria (orphelins
// signalés), santé et raisons, demande manage-dtrack déposée avec l'action
// seule (jamais une liste de projets), une seule à la fois, audit, passe
// automatique (synchronisation horaire, jamais de nettoyage), module absent ou
// en panne : rien de déposé ; aucune valeur secrète dans l'API.

import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig, type ConsoleConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import type { Role } from '#shared/schemas'
import { SYNC_EVERY_MS, dtrackTick, projectKey, readDtrackStatus, type DtrackView } from '../../server/dtrack'
import dtGet from '../../server/api/catalog/modules/[id]/dtrack/index.get'
import dtPost from '../../server/api/catalog/modules/[id]/dtrack/index.post'

// Clé de projet Dependency-Track (scanoria-<12 hex>), construite pour ne pas ressembler à un secret.
const dtKey = (hex: string) => ['scanoria', hex].join('-')
const UUID_A = '11111111-2222-4333-8444-555555555555'
const UUID_B = '66666666-7777-4888-9999-aaaaaaaaaaaa'
const UUID_V = 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff'

describe.skipIf(!DATABASE_URL)('pilotage de Dependency-Track (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let cfg: ConsoleConfig
  let server: Server
  let base: string
  let projectId = ''
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }

  const call = (method: string, path: string, role: Role | null, body?: unknown) => fetch(`${base}${path}`, {
    method,
    headers: { ...(role ? { 'x-test-role': role } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const json = async <T = Record<string, unknown>>(res: Response) => await res.json() as T
  const writeModules = (mods: { id: string, enabled?: boolean, status?: string }[]) => writeFile(join(root, 'modules.json'), JSON.stringify({
    modules: mods.map(m => ({
      id: m.id, version: '4.14.7', type: 'service', status: m.status ?? 'healthy', enabled: m.enabled ?? true,
      installed_at: '2026-12-04T08:00:00Z', options: {}, testbed: null,
      route: { hostname: 'dtrack.analyse.exemple.test', url: 'https://dtrack.analyse.exemple.test' },
    })),
    operations: [], feeds: [],
  }))
  const status = (over: Record<string, unknown> = {}) => ({
    version: 1, at: new Date().toISOString(), reachable: true, dt_version: '4.14.7', admin_known: true,
    scan_key: { valid: true, renewed: false, permissions: ['BOM_UPLOAD', 'PROJECT_CREATION_UPLOAD', 'VIEW_POLICY_VIOLATION', 'VIEW_PORTFOLIO', 'VIEW_VULNERABILITY'] },
    portfolio: { projects: 3, components: 120, vulnerabilities: 7, critical: 1, high: 2, medium: 3, low: 1, policyViolationsTotal: 2, inheritedRiskScore: 21.5 },
    projects: [
      { key: projectKey(projectId), versions_total: 3, tagged: true, versions: [
        { uuid: UUID_A, version: 'main', active: true, last_bom_import: '2026-12-04T09:00:00Z', metrics: { critical: 1, high: 2, policyViolationsTotal: 2 } },
        { uuid: UUID_V, version: 'v1.0.0', active: true, last_bom_import: '2026-12-01T09:00:00Z', metrics: {} },
      ] },
      { key: dtKey('0123456789ab'), versions_total: 1, tagged: true, versions: [
        { uuid: UUID_B, version: 'main', active: true, last_bom_import: null, metrics: {} },
      ] },
      { key: dtKey('fedcba987654'), versions_total: 1, tagged: false, versions: [
        { uuid: UUID_V, version: 'main', active: true, last_bom_import: null, metrics: {} },
      ] },
    ],
    scanoria_projects: 2, other_projects: 1,
    policies: [{ name: 'Licences interdites', operator: 'ANY', violation_state: 'FAIL', conditions: 2, subjects: ['LICENSE'], projects: 0, global: true }],
    keep_versions: 20,
    last_cleanup: { at: '2026-12-04T03:00:00Z', orphans: 1, versions: 4, failed: 0, left: 0, keep_versions: 20 },
    ...over,
  })
  const writeStatus = (st: unknown) => writeFile(join(root, 'dtrack-status.json'), typeof st === 'string' ? st : JSON.stringify(st))
  const requests = async () => (await db.pool.query<{ id: string, params: Record<string, unknown>, status: string, requested_by: number | null }>(
    `SELECT id::text, params, status, requested_by FROM helper_requests WHERE type = 'manage-dtrack' ORDER BY created_at`)).rows
  const finishAll = () => db.pool.query(`UPDATE helper_requests SET status = 'ok', finished_at = now() WHERE type = 'manage-dtrack' AND status = 'pending'`)

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-dtrack-'))
    for (const d of ['requests/incoming', 'requests/tmp', 'uploads', 'catalog']) await mkdir(join(root, d), { recursive: true })
    await writeFile(join(root, 'VERSION'), '1.1.22\n')
    await writeFile(join(root, 'catalog/catalog-index.json'), JSON.stringify({ schema: 1, version: 40, generated_at: '2026-12-04T08:00:00Z', packs: [], modules: [] }))
    await writeModules([{ id: 'dependency-track' }])
    cfg = loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests'), NUXT_UPLOADS_DIR: join(root, 'uploads'),
      NUXT_STATE_FILE: join(root, 'state.json'), NUXT_VERSION_FILE: join(root, 'VERSION'),
      NUXT_CATALOG_INDEX_FILE: join(root, 'catalog/catalog-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'modules.json'),
      NUXT_DTRACK_STATUS_FILE: join(root, 'dtrack-status.json'),
    })
    setConfig(cfg)
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('boutique', 'Boutique', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'))
       RETURNING id::text`)).rows[0]!.id
    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/catalog/modules/:id/dtrack', dtGet)
    router.post('/api/catalog/modules/:id/dtrack', dtPost)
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
    await db.pool.query(`DELETE FROM helper_requests WHERE type = 'manage-dtrack'`)
    await writeModules([{ id: 'dependency-track' }])
    await writeStatus(status())
  })

  it('droits : lecture pour tous, actions pour l’administrateur seul', async () => {
    const URL = '/api/catalog/modules/dependency-track/dtrack'
    expect((await call('GET', URL, null)).status).toBe(401)
    expect((await call('GET', URL, 'viewer')).status).toBe(200)
    for (const role of ['viewer', 'operator'] as const) {
      expect((await call('POST', URL, role, { action: 'sync' })).status).toBe(403)
    }
    expect((await call('GET', '/api/catalog/modules/sonarqube/dtrack', 'viewer')).status).toBe(404)
    expect((await call('POST', URL, 'admin', { action: 'drop-all' })).status).toBe(400)
    expect((await call('POST', URL, 'admin', { action: 'cleanup', keep: ['scanoria-0123456789ab'] })).status).toBe(400)
    expect(await requests()).toHaveLength(0)
  })

  it('état relu et rattaché aux projets Scanoria, orphelins comptés', async () => {
    const v = await json<DtrackView>(await call('GET', '/api/catalog/modules/dependency-track/dtrack', 'viewer'))
    expect(v).toMatchObject({ installed: true, healthy: true, enabled: true, url: 'https://dtrack.analyse.exemple.test', orphans: 1, stale: false, missing_permissions: [] })
    expect(v.health).toEqual({ level: 'ok', reasons: [] })
    expect(v.projects[0]).toMatchObject({ key: projectKey(projectId), project: { id: projectId, slug: 'boutique', name: 'Boutique' }, versions_total: 3, latest: { uuid: UUID_A, version: 'main' } })
    expect(v.projects[1]).toMatchObject({ key: dtKey('0123456789ab'), project: null, tagged: true })
    expect(v.projects[2]).toMatchObject({ key: dtKey('fedcba987654'), project: null, tagged: false })
    expect(v.status?.portfolio).toMatchObject({ critical: 1, components: 120 })
    expect(JSON.stringify(v)).not.toMatch(/password|odt_|apiKey/i)
  })

  it('raisons : clé invalide, droits manquants, état ancien, admin inconnu, nettoyage incomplet', async () => {
    await writeStatus(status({
      at: '2026-01-01T00:00:00Z', admin_known: false,
      scan_key: { valid: false, renewed: false, permissions: ['BOM_UPLOAD'] }, truncated: true,
      last_cleanup: { at: '2026-01-01T00:00:00Z', orphans: 0, versions: 0, failed: 2, left: 0, keep_versions: 20 },
    }))
    const v = await json<DtrackView>(await call('GET', '/api/catalog/modules/dependency-track/dtrack', 'viewer'))
    expect(v.health.level).toBe('error')
    expect(v.health.reasons).toEqual(['admin-unknown', 'scan-key-invalid', 'permissions', 'stale', 'truncated', 'cleanup-incomplete'])
    expect(v.missing_permissions).toEqual(['PROJECT_CREATION_UPLOAD', 'VIEW_PORTFOLIO', 'VIEW_VULNERABILITY', 'VIEW_POLICY_VIOLATION'])
    await writeStatus({ version: 1, at: new Date().toISOString(), reachable: false, error: { code: 'E_DTRACK_UNAVAILABLE', message: 'down' } })
    const down = await json<DtrackView>(await call('GET', '/api/catalog/modules/dependency-track/dtrack', 'viewer'))
    expect(down.health).toEqual({ level: 'error', reasons: ['unreachable'] })
    await writeStatus('{pas du json')
    const none = await json<DtrackView>(await call('GET', '/api/catalog/modules/dependency-track/dtrack', 'viewer'))
    expect(none).toMatchObject({ status: null, health: { level: 'warning', reasons: ['no-status'] } })
    expect(await readDtrackStatus(join(root, 'absent.json'))).toBeNull()
  })

  it('action : demande déposée avec l’action seule, une à la fois, auditée', async () => {
    const URL = '/api/catalog/modules/dependency-track/dtrack'
    const r = await call('POST', URL, 'admin', { action: 'cleanup' })
    expect(r.status).toBe(202)
    const out = await json(r)
    expect(out).toMatchObject({ type: 'manage-dtrack', status: 'pending' })
    const rows = await requests()
    expect(rows).toHaveLength(1)
    expect(rows[0]!.params).toEqual({ action: 'cleanup', keep_versions: 20 })
    expect(Number(rows[0]!.requested_by)).toBe(users.admin)
    const files = await readdir(join(root, 'requests/incoming'))
    const file = JSON.parse(await readFile(join(root, 'requests/incoming', files.find(f => f.includes(rows[0]!.id))!), 'utf8'))
    expect(file).toMatchObject({ type: 'manage-dtrack', params: { action: 'cleanup', keep_versions: 20 } })
    const busy = await call('POST', URL, 'admin', { action: 'sync' })
    expect(busy.status).toBe(409)
    expect((await json(busy)).data).toMatchObject({ code: 'E_HELPER_BUSY' })
    const v = await json<DtrackView>(await call('GET', URL, 'viewer'))
    expect(v.pending).toEqual({ id: rows[0]!.id, action: 'cleanup' })
    const audit = await db.pool.query(`SELECT action, target_id FROM audit_log WHERE action = 'dtrack.cleanup'`)
    expect(audit.rows).toEqual([{ action: 'dtrack.cleanup', target_id: 'dependency-track' }])
    await db.pool.query(`UPDATE helper_requests SET status = 'error', code = 'E_DTRACK_ADMIN', message = 'admin password unknown', finished_at = now() WHERE type = 'manage-dtrack'`)
    const after = await json<DtrackView>(await call('GET', URL, 'viewer'))
    expect(after.pending).toBeNull()
    expect(after.last_request).toMatchObject({ action: 'cleanup', status: 'error', code: 'E_DTRACK_ADMIN' })
  })

  it('module en panne ou désactivé : action refusée, rien de déposé', async () => {
    await writeModules([{ id: 'dependency-track', status: 'failed' }])
    const r = await call('POST', '/api/catalog/modules/dependency-track/dtrack', 'admin', { action: 'sync' })
    expect(r.status).toBe(409)
    const v = await json<DtrackView>(await call('GET', '/api/catalog/modules/dependency-track/dtrack', 'viewer'))
    expect(v.health.reasons[0]).toBe('unhealthy')
    await writeModules([{ id: 'dependency-track', enabled: false }])
    expect(await dtrackTick(db.pool, cfg)).toBeNull()
    await writeModules([])
    expect((await call('GET', '/api/catalog/modules/dependency-track/dtrack', 'viewer')).status).toBe(404)
    expect(await dtrackTick(db.pool, cfg)).toBeNull()
    expect(await requests()).toHaveLength(0)
  })

  it('passe automatique : synchronisation horaire seulement, jamais de nettoyage', async () => {
    const age = (ms: number) => db.pool.query(
      `UPDATE helper_requests SET created_at = now() - make_interval(secs => $1::float8 / 1000) WHERE type = 'manage-dtrack'`, [ms])
    expect(await dtrackTick(db.pool, cfg)).toBe('sync')
    expect(await dtrackTick(db.pool, cfg)).toBeNull() // demande en cours
    await finishAll()
    expect(await dtrackTick(db.pool, cfg)).toBeNull()
    await age(SYNC_EVERY_MS + 60_000)
    expect(await dtrackTick(db.pool, cfg)).toBe('sync')
    await finishAll()
    await age(10 * SYNC_EVERY_MS)
    expect(await dtrackTick(db.pool, cfg)).toBe('sync')
    const rows = await requests()
    expect(rows.map(r => r.params.action)).toEqual(['sync', 'sync', 'sync'])
    expect(rows.every(r => r.requested_by === null)).toBe(true)
    const audit = await db.pool.query(`SELECT count(*)::int AS n FROM audit_log WHERE action = 'dtrack.sync' AND actor_type = 'system'`)
    expect(audit.rows[0]!.n).toBe(3)
  })
})
