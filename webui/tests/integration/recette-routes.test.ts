// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Routes de la 0.10 (chantier E) contre PostgreSQL : politique de recette
// réservée à un administrateur connecté en personne (jeton d'API, jeton OIDC
// ou compte « agent » refusés) ; rapport de la CD par jeton du projet,
// cloisonné par projet, URL hors modèle refusée ; vue « Surface » en lecture,
// propositions IA réservées à un opérateur, jamais une déclaration de cible.

import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import type { Role } from '#shared/schemas'
import { createTarget } from '../../server/deploy/targets'
import { setRecetteDeps } from '../../server/deploy/recette'
import recettePut from '../../server/api/deploy/targets/[id]/recette.put'
import recetteDelete from '../../server/api/deploy/targets/[id]/recette.delete'
import recettePost from '../../server/api/projects/[id]/recette.post'
import surfaceGet from '../../server/api/projects/[id]/surface/index.get'
import proposalsPost from '../../server/api/projects/[id]/surface/proposals.post'

const POLICY = { url_pattern: 'https://*.recette.exemple.test', owner: 'Équipe recette', attestation: 'Autorisé par la responsable sécurité', ttl_minutes: 30 }

describe.skipIf(!DATABASE_URL)('routes recette et surface (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let server: Server
  let base: string
  let project: string
  let other: string
  let cdId: string
  let agentId: number
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }

  type Who = Role | 'agent' | { token: string, scopes?: string[] }
  async function call(path: string, who: Who, init: { method?: string, json?: unknown } = {}) {
    const headers: Record<string, string> = init.json === undefined ? {} : { 'content-type': 'application/json' }
    if (typeof who === 'string') headers['x-test-role'] = who
    else headers['x-test-token'] = JSON.stringify(who)
    const res = await fetch(`${base}${path}`, { method: init.method ?? 'GET', headers, body: init.json === undefined ? undefined : JSON.stringify(init.json) })
    const text = await res.text()
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- réponses JSON lues librement par les assertions
    let data: Record<string, any> = {}
    try {
      data = JSON.parse(text)
    }
    catch { /* corps vide */ }
    return { status: res.status, data, text }
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-recette-api-'))
    for (const d of ['requests/incoming', 'requests/tmp']) await mkdir(join(root, d), { recursive: true })
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests'),
      NUXT_CATALOG_INDEX_FILE: join(root, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'absent-state.json'),
    }))
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    agentId = Number((await createUser(db.pool, { username: 'agent-ci', role: 'admin', password: 'agent-long-password' })).id)
    await db.pool.query(`UPDATE users SET kind = 'agent' WHERE id = $1`, [agentId])
    const mk = async (slug: string) => (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`, [slug])).rows[0]!.id
    project = await mk('app')
    other = await mk('autre')
    cdId = (await createTarget(db.pool, project, {
      kind: 'cd-trigger', environment: 'recette', on_trigger: 'release', enabled: true, config: { provider: 'forge', workflow: 'recette.yml' },
    } as never, { type: 'user', userId: users.admin, username: 'admin' })).id
    setRecetteDeps({
      async createTarget(q, input) {
        const r = await q.query<{ id: string }>(
          `INSERT INTO dast_targets (name, url, owner, attestation, attested_by, kind, expires_at, project_id, deployment_id, created_via)
           VALUES ($1, $2, $3, $4, $5, 'ephemeral', $6, $7, $8, 'recette') RETURNING id::text`,
          [input.name, input.url, input.owner, input.attestation, input.attestedBy, input.expiresAt, input.projectId, input.deploymentId])
        return { target: { id: r.rows[0]!.id } }
      },
      async enqueueDast() {
        return { scanId: '00000000-0000-4000-8000-000000000000' }
      },
    })

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role')
      if (role) {
        const id = role === 'agent' ? agentId : users[role as Role]
        const r = role === 'agent' ? 'admin' : role
        event.context.auth = { user: { id, username: role, displayName: null, role: r, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' } as never
      }
      const token = getHeader(event, 'x-test-token')
      if (token) {
        const t = JSON.parse(token) as { token: string, scopes?: string[] }
        event.context.apiToken = { id: t.token, apiTokenId: null, projectId: t.token, scopes: t.scopes ?? ['scan:create', 'scan:read'], prefix: 'sc_test', label: 'oidc:forge' } as never
        // Un jeton n'ouvre jamais de session : un appel « administrateur » par jeton reste un jeton.
        event.context.auth = { user: { id: users.admin, username: 'admin', displayName: null, role: 'admin', locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' } as never
      }
    }))
    const router = createRouter()
    router.put('/api/deploy/targets/:id/recette', recettePut)
    router.delete('/api/deploy/targets/:id/recette', recetteDelete)
    router.post('/api/projects/:id/recette', recettePost)
    router.get('/api/projects/:id/surface', surfaceGet)
    router.post('/api/projects/:id/surface/proposals', proposalsPost)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    setRecetteDeps(null)
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('politique : ni lecteur, ni opérateur, ni compte agent, ni jeton ; administrateur humain oui', async () => {
    const path = `/api/deploy/targets/${cdId}/recette`
    expect((await call(path, 'viewer', { method: 'PUT', json: POLICY })).status).toBe(403)
    expect((await call(path, 'operator', { method: 'PUT', json: POLICY })).status).toBe(403)
    const agent = await call(path, 'agent', { method: 'PUT', json: POLICY })
    expect(agent).toMatchObject({ status: 403, data: { data: { code: 'E_NOT_HUMAN' } } })
    const token = await call(path, { token: project }, { method: 'PUT', json: POLICY })
    expect(token).toMatchObject({ status: 403, data: { data: { code: 'E_NOT_HUMAN' } } })
    expect((await call(path, 'admin', { method: 'PUT', json: { ...POLICY, url_pattern: 'https://192.0.2.10' } })).status).toBe(400)
    expect((await call(path, 'admin', { method: 'PUT', json: { ...POLICY, declared_by: users.viewer } })).status).toBe(400)
    const ok = await call(path, 'admin', { method: 'PUT', json: POLICY })
    expect(ok).toMatchObject({ status: 200, data: { recette: { url_pattern: POLICY.url_pattern, declared_by: users.admin } } })
    expect((await call('/api/deploy/targets/00000000-0000-4000-8000-000000000000/recette', 'admin', { method: 'PUT', json: POLICY })).status).toBe(404)
  })

  it('rapport de la CD : jeton du projet, URL conforme, cloisonné, jamais l\'attestation', async () => {
    const sha = randomBytes(20).toString('hex')
    const scan = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, finished_at)
       SELECT id, 1, 'release', 50, 'refs/tags/v1.0.0', $2, profile_id, gate_id, 'done', 'passed', now() FROM projects WHERE id = $1 RETURNING id::text`, [project, sha])).rows[0]!.id
    await db.pool.query(`INSERT INTO deployments (target_id, scan_id, status) VALUES ($1, $2, 'running')`, [cdId, scan])
    const path = `/api/projects/${project}/recette`
    expect((await call(path, { token: project, scopes: ['scan:read'] }, { method: 'POST', json: { scan_id: scan, url: 'https://pr-1.recette.exemple.test' } })).status).toBe(403)
    expect((await call(`/api/projects/${other}/recette`, { token: other }, { method: 'POST', json: { scan_id: scan, url: 'https://pr-1.recette.exemple.test' } })).status).toBe(404)
    const bad = await call(path, { token: project }, { method: 'POST', json: { scan_id: scan, url: 'https://pr-1.recette.exemple.test.attaquant.exemple' } })
    expect(bad).toMatchObject({ status: 422, data: { data: { code: 'E_RECETTE_URL' } } })
    expect((await call(path, { token: project }, { method: 'POST', json: { scan_id: scan, url: 'https://pr-1.recette.exemple.test', extra: 1 } })).status).toBe(400)
    const ok = await call(path, { token: project }, { method: 'POST', json: { scan_id: scan, url: 'https://pr-1.recette.exemple.test' } })
    expect(ok.status).toBe(201)
    expect(ok.data).toMatchObject({ url: 'https://pr-1.recette.exemple.test/' })
    expect(ok.text).not.toContain('responsable sécurité')
    expect((await call(path, { token: project }, { method: 'POST', json: { scan_id: scan, url: 'https://pr-1.recette.exemple.test' } })).status).toBe(200)
    const gone = await call(path, { token: project }, { method: 'POST', json: { scan_id: scan, state: 'destroyed' } })
    expect(gone).toMatchObject({ status: 200, data: { expired: 1 } })
    const audit = await db.pool.query<{ actor_type: string, actor_username: string }>(`SELECT actor_type, actor_username FROM audit_log WHERE action = 'deploy.recette.target'`)
    expect(audit.rows[0]).toMatchObject({ actor_type: 'system', actor_username: 'oidc:forge' })
  })

  it('retrait de la politique : administrateur humain seulement', async () => {
    const path = `/api/deploy/targets/${cdId}/recette`
    expect((await call(path, { token: project }, { method: 'DELETE' })).status).toBe(403)
    expect((await call(path, 'agent', { method: 'DELETE' })).status).toBe(403)
    expect((await call(path, 'operator', { method: 'DELETE' })).status).toBe(403)
    expect((await call(path, 'admin', { method: 'DELETE' })).status).toBeLessThan(300)
  })

  it('surface : lecture pour un lecteur, propositions pour un opérateur, 409 sans cartographie', async () => {
    const v = await call(`/api/projects/${project}/surface`, 'viewer')
    expect(v).toMatchObject({ status: 200, data: { surface: null, ai: { connector: false } } })
    expect((await call(`/api/projects/${project}/surface/proposals`, 'viewer', { method: 'POST' })).status).toBe(403)
    const none = await call(`/api/projects/${project}/surface/proposals`, 'operator', { method: 'POST' })
    expect(none).toMatchObject({ status: 409, data: { data: { code: 'E_SURFACE_NONE' } } })
    await db.pool.query(`INSERT INTO attack_surfaces (project_id, commit_sha, data) VALUES ($1, $2, '{"routes": []}')`, [project, 'a'.repeat(40)])
    const noAi = await call(`/api/projects/${project}/surface/proposals`, 'operator', { method: 'POST' })
    expect(noAi).toMatchObject({ status: 409, data: { data: { code: 'E_SURFACE_AI_UNAVAILABLE' } } })
    expect((await call('/api/projects/00000000-0000-4000-8000-000000000000/surface', 'viewer')).status).toBe(404)
  })
})
