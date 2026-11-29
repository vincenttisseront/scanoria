// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H10 (0.10, chantier B) contre PostgreSQL : API des registres (administrateur
// seulement, HTTPS imposé, jeton jamais rendu ni journalisé), découverte
// idempotente contre un faux registre OCI (une analyse par empreinte, V4 ;
// étiquette déplacée : nouvelle analyse ; image disparue : gone_at), image
// rattachée au projet par son étiquette OCI source, projet technique sinon.

import { mkdtemp, readdir, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeToken } from '../helpers/fake-forge'
import { fakeRegistry, type FakeRegistry } from '../helpers/fake-registry'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { setRegistryTransport } from '../../server/deploy/registry'
import { discoveryPass } from '../../server/registries/discover'
import type { Role } from '#shared/schemas'
import listGet from '../../server/api/registries/index.get'
import createPost from '../../server/api/registries/index.post'
import updatePatch from '../../server/api/registries/[id].patch'
import removeDelete from '../../server/api/registries/[id].delete'
import discoverPost from '../../server/api/registries/[id]/discover.post'
import imagesGet from '../../server/api/registries/[id]/images.get'

const HOST = 'registre.exemple.test'

describe.skipIf(!DATABASE_URL)('registry-routes : registres surveillés (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let imagesDir: string
  let server: Server
  let base: string
  let reg: FakeRegistry
  let project: string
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

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-registry-api-'))
    imagesDir = join(root, 'images')
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_IMAGES_DIR: imagesDir,
      NUXT_CATALOG_INDEX_FILE: join(root, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'absent-state.json'),
    }))
    reg = fakeRegistry(HOST)
    setRegistryTransport(reg.transport)
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    project = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch)
       VALUES ('app', 'App', 'git', 'https://forge.exemple.test/equipe/app.git', (SELECT id FROM profiles WHERE slug = 'rapide'),
               (SELECT id FROM gates WHERE slug = 'defaut'), 'main') RETURNING id::text`)).rows[0]!.id

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/registries', listGet)
    router.post('/api/registries', createPost)
    router.patch('/api/registries/:id', updatePatch)
    router.delete('/api/registries/:id', removeDelete)
    router.post('/api/registries/:id/discover', discoverPost)
    router.get('/api/registries/:id/images', imagesGet)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    setRegistryTransport()
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('administrateur seulement, HTTPS imposé, jeton jamais rendu ni dans l\'audit', async () => {
    const token = fakeToken()
    for (const role of ['viewer', 'operator'] as const) {
      expect((await call('/api/registries', role)).status).toBe(403)
      expect((await call('/api/registries', role, { method: 'POST', json: { name: 'interne', kind: 'oci', base_url: `https://${HOST}` } })).status).toBe(403)
    }
    const bad = [
      { name: 'interne', kind: 'oci', base_url: `http${''}://${HOST}` },
      { name: 'interne', kind: 'oci', base_url: `https://${HOST}/v2` },
      { name: 'interne', kind: 'oci', base_url: `https://robot:x@${HOST}` },
      { name: 'Interne', kind: 'oci', base_url: `https://${HOST}` },
      { name: 'interne', kind: 'quay', base_url: `https://${HOST}` },
      { name: 'interne', kind: 'oci', base_url: `https://${HOST}`, include: ['a b'] },
      { name: 'interne', kind: 'oci', base_url: `https://${HOST}`, extra: 1 },
    ]
    for (const json of bad) expect((await call('/api/registries', 'admin', { method: 'POST', json })).status, JSON.stringify(json)).toBe(400)
    const created = await call('/api/registries', 'admin', { method: 'POST', json: { name: 'interne', kind: 'oci', base_url: `https://${HOST}`, username: 'robot', token, exclude: ['**:dev-*'] } })
    expect(created.status).toBe(201)
    expect(created.text).not.toContain(token)
    expect(created.data).toMatchObject({ name: 'interne', kind: 'oci', has_token: true, images: 0, exclude: ['**:dev-*'] })
    expect(created.data).not.toHaveProperty('credential_id')
    expect((await call('/api/registries', 'admin', { method: 'POST', json: { name: 'interne', kind: 'oci', base_url: `https://${HOST}` } })).status).toBe(409)
    const list = await call('/api/registries', 'admin')
    expect(list.text).not.toContain(token)
    expect(list.data.registries).toHaveLength(1)
    const audit = await db.pool.query<{ details: unknown }>(`SELECT details FROM audit_log WHERE action LIKE 'registries.%'`)
    expect(JSON.stringify(audit.rows)).not.toContain(token)

    const id = created.data.id as string
    // Retrait du jeton : registre public, toujours sans valeur rendue.
    const patched = await call(`/api/registries/${id}`, 'admin', { method: 'PATCH', json: { token: null, username: null } })
    expect(patched.status).toBe(200)
    expect(patched.data.has_token).toBe(false)
    expect((await call(`/api/registries/${id}`, 'admin', { method: 'PATCH', json: { base_url: `http${''}://${HOST}` } })).status).toBe(400)
    expect((await call(`/api/registries/${id}`, 'operator', { method: 'PATCH', json: { enabled: false } })).status).toBe(403)
    expect((await call('/api/registries/00000000-0000-4000-8000-000000000000', 'admin', { method: 'PATCH', json: { enabled: false } })).status).toBe(404)
  })

  it('découverte idempotente : une analyse par empreinte, étiquette déplacée réanalysée, image disparue notée', async () => {
    const id = (await call('/api/registries', 'admin')).data.registries[0].id as string
    reg.addImage('equipe/app', 'v1', { 'org.opencontainers.image.source': 'https://forge.exemple.test/equipe/app' })
    reg.addImage('equipe/app', 'dev-1')
    reg.addImage('outils/base', 'v1')
    expect((await call(`/api/registries/${id}/discover`, 'operator', { method: 'POST' })).status).toBe(403)
    const first = await call(`/api/registries/${id}/discover`, 'admin', { method: 'POST' })
    expect(first.status).toBe(200)
    expect(first.data).toMatchObject({ repositories: 2, images: 2, added: 2, gone: 0, attached: 1, enqueued: 2 })
    const scans = await db.pool.query<{ project_id: string, trigger: string, ref: string, profile: string, registry_image_id: string }>(
      `SELECT s.project_id::text, s.trigger, s.ref, p.slug AS profile, s.registry_image_id::text
         FROM scans s JOIN profiles p ON p.id = s.profile_id ORDER BY s.ref`)
    expect(scans.rows).toHaveLength(2)
    expect(scans.rows.every(s => s.trigger === 'registry' && s.profile === 'conteneur')).toBe(true)
    expect(scans.rows[0]).toMatchObject({ project_id: project, ref: 'image:interne/equipe/app' })
    const tech = await db.pool.query<{ id: string, source_kind: string }>(`SELECT id::text, source_kind FROM projects WHERE slug = 'registre-interne'`)
    expect(tech.rows[0]?.source_kind).toBe('image')
    expect(scans.rows[1]!.project_id).toBe(tech.rows[0]!.id)
    expect((await readdir(imagesDir)).sort((a, b) => a.localeCompare(b))).toEqual(scans.rows.map(s => s.registry_image_id).sort((a, b) => a.localeCompare(b)))

    // Même inventaire, analyses encore en file : rien de nouveau.
    const again = await call(`/api/registries/${id}/discover`, 'admin', { method: 'POST' })
    expect(again.data).toMatchObject({ added: 0, enqueued: 0, gone: 0 })
    // Analyses terminées : empreinte notée, jamais réanalysée (V4), dépôt retiré.
    await db.pool.query(`UPDATE scans SET status = 'done', verdict = 'passed', finished_at = now()`)
    expect((await call(`/api/registries/${id}/discover`, 'admin', { method: 'POST' })).data).toMatchObject({ added: 0, enqueued: 0 })
    expect(await readdir(imagesDir)).toEqual([])
    const images = await call(`/api/registries/${id}/images`, 'admin')
    expect(images.data.images.every((i: { scanned: boolean }) => i.scanned)).toBe(true)
    expect(await db.pool.query('SELECT 1 FROM scans').then(r => r.rowCount)).toBe(2)

    // Étiquette déplacée : nouvelle empreinte analysée, l'ancienne disparaît.
    reg.addImage('equipe/app', 'v1', { 'org.opencontainers.image.source': 'https://forge.exemple.test/equipe/app', 'org.opencontainers.image.revision': 'b'.repeat(40) })
    const moved = await call(`/api/registries/${id}/discover`, 'admin', { method: 'POST' })
    expect(moved.data).toMatchObject({ added: 1, gone: 1, enqueued: 1 })
    const gone = await call(`/api/registries/${id}/images?gone=1`, 'admin')
    expect(gone.data.images.filter((i: { gone_at: string | null }) => i.gone_at)).toHaveLength(1)
    expect((await call(`/api/registries/${id}/images`, 'admin')).data.images).toHaveLength(2)
  })

  it('passage planifié : registre désactivé ignoré, erreur de registre notée par son code seul', async () => {
    const id = (await call('/api/registries', 'admin')).data.registries[0].id as string
    reg.override = u => (u.pathname === '/v2/_catalog' ? { status: 500, headers: {}, body: Readable.from([]) } : null)
    const failed = await call(`/api/registries/${id}/discover`, 'admin', { method: 'POST' })
    expect(failed.status).toBe(502)
    expect(failed.data.data).toMatchObject({ code: 'E_REGISTRY', reason: 'E_REGISTRY_RESPONSE' })
    const row = (await call('/api/registries', 'admin')).data.registries[0]
    expect(row.last_error).toMatch(/^E_REGISTRY_RESPONSE/)
    reg.override = null
    await call(`/api/registries/${id}`, 'admin', { method: 'PATCH', json: { enabled: false } })
    const before = reg.log.length
    await discoveryPass(db.pool, { imagesDir, everyMs: 0 })
    expect(reg.log.length).toBe(before)
  })

  it('suppression : images, projet technique et jeton retirés', async () => {
    const id = (await call('/api/registries', 'admin')).data.registries[0].id as string
    expect((await call(`/api/registries/${id}`, 'operator', { method: 'DELETE' })).status).toBe(403)
    expect((await call(`/api/registries/${id}`, 'admin', { method: 'DELETE' })).status).toBeLessThan(300)
    expect((await db.pool.query('SELECT 1 FROM registry_images')).rowCount).toBe(0)
    expect((await call('/api/registries', 'admin')).data.registries).toEqual([])
    expect((await db.pool.query(`SELECT 1 FROM credentials WHERE kind = 'registry-token'`)).rowCount).toBe(0)
  })
})
