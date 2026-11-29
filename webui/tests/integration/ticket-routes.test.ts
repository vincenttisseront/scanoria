// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// API des tickets (0.9, chantier B : H9) contre PostgreSQL : rôles
// (administrateur pour les gestionnaires et les réglages, opérateur pour
// créer un ticket, lecture pour les vues), validation zod, jeton jamais
// rendu, audit sans le jeton, création et état d'un ticket sur le résultat.

import { randomBytes } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeToken } from '../helpers/fake-forge'
import { installFakeTickets, type FakeTickets } from '../helpers/fake-tickets'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { encryptSecret } from '../../server/utils/secrets'
import { setForgeRetryDelays, setForgeTransport } from '../../server/forges/http'
import { setConsoleUrl } from '../../server/forges/context'
import type { Role } from '#shared/schemas'
import trackersGet from '../../server/api/tickets/trackers.get'
import trackersPost from '../../server/api/tickets/trackers.post'
import trackerPatch from '../../server/api/tickets/trackers/[id].patch'
import trackerDelete from '../../server/api/tickets/trackers/[id].delete'
import trackerCheck from '../../server/api/tickets/trackers/[id]/check.post'
import projectGet from '../../server/api/tickets/projects/[id].get'
import projectPut from '../../server/api/tickets/projects/[id].put'
import findingGet from '../../server/api/tickets/findings/[id].get'
import findingPost from '../../server/api/tickets/findings/[id].post'

const FORGE = 'forge.exemple.test'
const JIRA = 'jira.exemple.test'

describe.skipIf(!DATABASE_URL)('API des tickets (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let server: Server
  let base: string
  let project: string
  let fake: FakeTickets
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }

  async function call(path: string, role: Role, init: { method?: string, json?: unknown } = {}) {
    const res = await fetch(`${base}${path}`, {
      method: init.method ?? 'GET',
      headers: { 'x-test-role': role, ...(init.json === undefined ? {} : { 'content-type': 'application/json' }) },
      body: init.json === undefined ? undefined : JSON.stringify(init.json),
    })
    const text = await res.text()
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- réponses JSON lues librement par les assertions
    let data: Record<string, any> = {}
    try {
      data = JSON.parse(text)
    }
    catch { /* corps vide */ }
    return { status: res.status, data, text }
  }

  async function finding(severity = 'high'): Promise<string> {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, status)
       VALUES ($1, $2, 'semgrep', $3, 'sast', $4, 'Problème', 'src/a.ts', 'new') RETURNING id::text`,
      [project, randomBytes(32).toString('hex'), `r-${randomBytes(3).toString('hex')}`, severity])).rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-tickets-api-'))
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    process.env.NUXT_AI_ENDPOINT_FILE = join(root, 'absent-ai.json')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url,
      NUXT_CATALOG_INDEX_FILE: join(root, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'absent-state.json'),
    }))
    setConsoleUrl('https://analyse.exemple.test')
    setForgeRetryDelays([1, 1])
    fake = installFakeTickets(FORGE, JIRA)
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    const cred = await encryptSecret(db.pool, { kind: 'token', value: fakeToken() })
    const forge = (await db.pool.query<{ id: string }>(
      `INSERT INTO forges (kind, name, base_url, credential_id) VALUES ('forgejo', 'Forge', $1, $2) RETURNING id::text`, [`https://${FORGE}`, cred])).rows[0]!.id
    project = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, forge_id, repo_full_name, profile_id, gate_id, default_branch)
       VALUES ('app', 'App', 'git', $1, $2, 'equipe/app', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'main')
       RETURNING id::text`, [`https://${FORGE}/equipe/app.git`, forge])).rows[0]!.id

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/tickets/trackers', trackersGet)
    router.post('/api/tickets/trackers', trackersPost)
    router.patch('/api/tickets/trackers/:id', trackerPatch)
    router.delete('/api/tickets/trackers/:id', trackerDelete)
    router.post('/api/tickets/trackers/:id/check', trackerCheck)
    router.get('/api/tickets/projects/:id', projectGet)
    router.put('/api/tickets/projects/:id', projectPut)
    router.get('/api/tickets/findings/:id', findingGet)
    router.post('/api/tickets/findings/:id', findingPost)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    setForgeTransport()
    setForgeRetryDelays()
    setConsoleUrl()
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    delete process.env.NUXT_AI_ENDPOINT_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('gestionnaires : administrateur seulement, forge créée d\'office, Jira déclaré, jeton jamais rendu', async () => {
    expect((await call('/api/tickets/trackers', 'operator')).status).toBe(403)
    const list = await call('/api/tickets/trackers', 'admin')
    expect(list.status).toBe(200)
    expect(list.data.items).toHaveLength(1)
    expect(list.data.items[0]).toMatchObject({ kind: 'forgejo', projects: 1 })

    const token = fakeToken()
    const bad = [
      { kind: 'jira', name: 'J', base_url: `http${''}://${JIRA}`, token },
      { kind: 'jira', name: 'J', base_url: `https://${JIRA}`, token: 'court' },
      { kind: 'gitlab', name: 'J', base_url: `https://${JIRA}`, token },
      { kind: 'jira', name: 'J\u0007', base_url: `https://${JIRA}`, token },
      { kind: 'jira', name: 'J', base_url: `https://${JIRA}`, token, extra: 1 },
    ]
    for (const json of bad) expect((await call('/api/tickets/trackers', 'admin', { method: 'POST', json })).status).toBe(400)
    expect((await call('/api/tickets/trackers', 'operator', { method: 'POST', json: { kind: 'jira', name: 'Jira', base_url: `https://${JIRA}`, token } })).status).toBe(403)
    const created = await call('/api/tickets/trackers', 'admin', { method: 'POST', json: { kind: 'jira', name: 'Jira', base_url: `https://${JIRA}`, token, issue_type: 'Bug' } })
    expect(created.status).toBe(201)
    expect(created.text).not.toContain(token)
    expect(created.data).toMatchObject({ kind: 'jira', has_token: true, config: { issue_type: 'Bug' } })
    expect(created.data).not.toHaveProperty('credential_id')
    expect((await call('/api/tickets/trackers', 'admin', { method: 'POST', json: { kind: 'jira', name: 'Jira', base_url: `https://${JIRA}`, token } })).status).toBe(409)
    const again = await call('/api/tickets/trackers', 'admin')
    expect(again.text).not.toContain(token)
    const audit = await db.pool.query(`SELECT details::text AS d FROM audit_log WHERE action LIKE 'tickets.%'`)
    for (const r of audit.rows) expect(r.d).not.toContain(token)

    const id = created.data.id as string
    expect((await call(`/api/tickets/trackers/${id}/check`, 'admin', { method: 'POST' })).data).toEqual({ ok: true, code: null })
    const rotated = fakeToken()
    expect((await call(`/api/tickets/trackers/${id}`, 'admin', { method: 'PATCH', json: { token: rotated } })).status).toBe(200)
    expect((await call(`/api/tickets/trackers/${id}`, 'admin', { method: 'PATCH', json: {} })).status).toBe(400)
    // Gestionnaire de forge : ni jeton, ni suppression.
    const forgeTracker = list.data.items[0].id as string
    expect((await call(`/api/tickets/trackers/${forgeTracker}`, 'admin', { method: 'PATCH', json: { token: rotated } })).status).toBe(400)
    expect((await call(`/api/tickets/trackers/${forgeTracker}`, 'admin', { method: 'DELETE' })).status).toBe(409)
    // Jira utilisé par un projet : suppression refusée ; libéré, supprimé.
    expect((await call(`/api/tickets/projects/${project}`, 'admin', { method: 'PUT', json: { tracker_id: id, project_key: 'SEC', min_severity: 'high' } })).status).toBe(200)
    expect((await call(`/api/tickets/trackers/${id}`, 'admin', { method: 'DELETE' })).status).toBe(409)
    expect((await call(`/api/tickets/projects/${project}`, 'admin', { method: 'PUT', json: { tracker_id: null, project_key: null, min_severity: 'high' } })).status).toBe(200)
    expect((await call(`/api/tickets/trackers/${id}`, 'admin', { method: 'DELETE' })).status).toBe(204)
    expect((await call(`/api/tickets/trackers/${id}`, 'admin', { method: 'DELETE' })).status).toBe(404)
  })

  it('réglages du projet : lecture pour tous, écriture administrateur, clé Jira et dépôt validés', async () => {
    const v = await call(`/api/tickets/projects/${project}`, 'viewer')
    expect(v.data).toMatchObject({ automatic: true, target: 'equipe/app', status: 'ok', min_severity: 'high' })
    const put = (json: unknown, role: Role = 'admin') => call(`/api/tickets/projects/${project}`, role, { method: 'PUT', json })
    expect((await put({ tracker_id: null, project_key: null, min_severity: 'medium' }, 'operator')).status).toBe(403)
    expect((await put({ tracker_id: null, project_key: '../x', min_severity: 'high' })).status).toBe(400)
    expect((await put({ tracker_id: null, project_key: null, min_severity: 'tout' })).status).toBe(400)
    expect((await put({ tracker_id: null, project_key: 'equipe/tickets', min_severity: 'off' })).data).toMatchObject({ target: 'equipe/tickets', min_severity: 'off' })
    expect((await put({ tracker_id: null, project_key: null, min_severity: 'high' })).status).toBe(200)
    expect((await call('/api/tickets/projects/00000000-0000-4000-8000-000000000000', 'viewer')).status).toBe(404)
    expect((await call('/api/tickets/projects/pas-un-uuid', 'viewer')).status).toBe(404)
  })

  it('ticket d\'un résultat : raison affichée, création par un opérateur, jamais deux', async () => {
    const fid = await finding('low')
    let v = await call(`/api/tickets/findings/${fid}`, 'viewer')
    expect(v.data).toMatchObject({ ticket: null, can_create: false, reason: 'not-confirmed' })
    const refused = await call(`/api/tickets/findings/${fid}`, 'operator', { method: 'POST', json: {} })
    expect(refused.status).toBe(409)
    expect(refused.data.data).toMatchObject({ code: 'E_PRECONDITION', reason: 'not-confirmed' })
    await db.pool.query(`UPDATE findings SET status = 'confirmed', status_by = $2, status_at = now() WHERE id = $1`, [fid, users.operator])
    v = await call(`/api/tickets/findings/${fid}`, 'viewer')
    expect(v.data).toMatchObject({ ticket: null, can_create: true, reason: 'below-threshold', automatic: false })
    expect((await call(`/api/tickets/findings/${fid}`, 'viewer', { method: 'POST', json: {} })).status).toBe(403)
    const before = fake.issues.get('equipe/app')?.length ?? 0
    const made = await call(`/api/tickets/findings/${fid}`, 'operator', { method: 'POST', json: {} })
    expect(made.status).toBe(200)
    expect(made.data).toMatchObject({ outcome: 'created', ticket: { state: 'open', linked_by: 'created', tracker: { kind: 'forgejo' } } })
    expect(made.data.ticket.external_url).toBe(`https://${FORGE}/equipe/app/issues/${made.data.ticket.external_id}`)
    expect((await call(`/api/tickets/findings/${fid}`, 'operator', { method: 'POST', json: {} })).data).toMatchObject({ outcome: 'exists' })
    expect(fake.issues.get('equipe/app')!.length).toBe(before + 1)
    expect((await call(`/api/tickets/findings/${fid}`, 'operator', { method: 'POST', json: { ticket_id: 'x' } })).status).toBe(400)
    const audit = await db.pool.query(`SELECT actor_username FROM audit_log WHERE action = 'tickets.create' ORDER BY id DESC LIMIT 1`)
    expect(audit.rows[0]?.actor_username).toBe('operator')
  })

  it('rattachement manuel à un ticket ouvert du même projet', async () => {
    const a = await finding()
    await db.pool.query(`UPDATE findings SET status = 'confirmed', status_by = $2, status_at = now() WHERE id = $1`, [a, users.operator])
    const t = (await call(`/api/tickets/findings/${a}`, 'operator', { method: 'POST', json: {} })).data.ticket
    const b = await finding('medium')
    await db.pool.query(`UPDATE findings SET status = 'confirmed', status_by = $2, status_at = now() WHERE id = $1`, [b, users.operator])
    const linked = await call(`/api/tickets/findings/${b}`, 'operator', { method: 'POST', json: { ticket_id: t.id } })
    expect(linked.data).toMatchObject({ outcome: 'linked', ticket: { id: t.id, linked_by: 'manual' } })
    const c = await finding()
    await db.pool.query(`UPDATE findings SET status = 'confirmed', status_by = $2, status_at = now() WHERE id = $1`, [c, users.operator])
    expect((await call(`/api/tickets/findings/${c}`, 'operator', { method: 'POST', json: { ticket_id: '00000000-0000-4000-8000-000000000000' } })).status).toBe(404)
  })
})
