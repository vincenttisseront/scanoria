// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Catalogues privés (0.10, chantier C, F15) contre PostgreSQL : droits
// (administrateur seul, SDK pour operator), empreinte confirmée, clé privée
// et clé officielle refusées et jamais enregistrées, retrait et désactivation
// bloqués par un module installé, résultats du helper appliqués, alertes,
// rafraîchissement quotidien, téléversement et SDK.

import { generateKeyPairSync } from 'node:crypto'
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
import { parseEnterpriseKey, isKeyProblem } from '../../server/catalog-private/keys'
import { applyPrivateCatalogResults, privateCatalogsPass, scheduleRefreshes } from '../../server/catalog-private/service'
import listGet from '../../server/api/catalog/private/index.get'
import addPost from '../../server/api/catalog/private/index.post'
import fingerprintPost from '../../server/api/catalog/private/fingerprint.post'
import patchRoute from '../../server/api/catalog/private/[id].patch'
import deleteRoute from '../../server/api/catalog/private/[id].delete'
import refreshPost from '../../server/api/catalog/private/[id]/refresh.post'
import uploadPut from '../../server/api/catalog/private/[id]/upload.put'
import sdkGet from '../../server/api/catalog/sdk.get'
import catalogGet from '../../server/api/catalog/index.get'

const notified = vi.hoisted(() => [] as { event: string, dedupKey: string, data: Record<string, unknown> }[])
vi.mock('../../server/notify', async (orig) => {
  const real = await orig<typeof import('../../server/notify')>()
  return { ...real, notify: vi.fn(async (_db: unknown, input: { event: string, dedupKey: string, data: Record<string, unknown> }) => {
    notified.push(input)
    return 1
  }) }
})

function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  const k = parseEnterpriseKey(pem)
  if (isKeyProblem(k)) throw new Error('clé de test')
  return { pem, fingerprint: k.fingerprint, privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }
}

const IMAGE = `registre.exemple.test/maison/outil@sha256:${'a'.repeat(64)}`

describe.skipIf(!DATABASE_URL)('catalogues privés (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let cfg: ConsoleConfig
  let server: Server
  let base: string
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }
  const official = newKey()

  const call = (method: string, path: string, role: Role | null, body?: unknown, raw?: Buffer) => fetch(`${base}${path}`, {
    method,
    headers: { ...(role ? { 'x-test-role': role } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    body: raw ? new Uint8Array(raw) : (body !== undefined ? JSON.stringify(body) : undefined),
  })
  const json = async <T = Record<string, unknown>>(res: Response) => await res.json() as T
  const writeState = (modules: { id: string, origin?: string }[]) => writeFile(join(root, 'modules.json'), JSON.stringify({
    modules: modules.map(m => ({ id: m.id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: '2026-11-29T08:00:00Z', options: {}, testbed: null, ...(m.origin ? { origin: m.origin } : {}) })),
    operations: [], feeds: [],
  }))
  const requestsOf = async (catalog: string) => (await db.pool.query<{ id: string, params: Record<string, unknown>, status: string }>(
    `SELECT id::text, params, status FROM helper_requests WHERE type = 'set-private-catalog' AND params->>'catalog_id' = $1 ORDER BY created_at`, [catalog])).rows
  const finish = (id: string, status: string, code: string | null, output: unknown = null) => db.pool.query(
    'UPDATE helper_requests SET status = $2, code = $3, output = $4, finished_at = now() WHERE id = $1', [id, status, code, output === null ? null : JSON.stringify(output)])

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-privcat-'))
    for (const d of ['requests/incoming', 'requests/tmp', 'uploads', 'catalog/private', 'sdk/lib']) await mkdir(join(root, d), { recursive: true })
    await writeFile(join(root, 'VERSION'), '0.10.0\n')
    await writeFile(join(root, 'update-pubkey.pem'), official.pem)
    await writeFile(join(root, 'catalog/catalog-index.json'), JSON.stringify({
      schema: 1, version: 30, generated_at: '2026-11-29T08:00:00Z', packs: [],
      modules: [{ id: 'gitleaks', name: 'gitleaks', type: 'scanner', version: '8.30.1', categories: ['secrets'], image: IMAGE, license: { spdx: 'MIT', restrictions: 'none' }, resources: { min_ram_mb: 64, min_cpu: 1, disk_mb: 10 } }],
    }))
    await writeFile(join(root, 'sdk/scanoria-sdk'), '#!/usr/bin/env python3\nprint("sdk")\n', { mode: 0o755 })
    await writeFile(join(root, 'sdk/lib/build.py'), '# build\n')
    await writeState([])
    process.env.NUXT_UPDATE_PUBKEY_FILE = join(root, 'update-pubkey.pem')
    process.env.NUXT_SDK_DIR = join(root, 'sdk')
    cfg = loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests'), NUXT_UPLOADS_DIR: join(root, 'uploads'),
      NUXT_STATE_FILE: join(root, 'state.json'), NUXT_VERSION_FILE: join(root, 'VERSION'),
      NUXT_CATALOG_INDEX_FILE: join(root, 'catalog/catalog-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'modules.json'),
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
    router.get('/api/catalog', catalogGet)
    router.get('/api/catalog/sdk', sdkGet)
    router.get('/api/catalog/private', listGet)
    router.post('/api/catalog/private', addPost)
    router.post('/api/catalog/private/fingerprint', fingerprintPost)
    router.patch('/api/catalog/private/:id', patchRoute)
    router.delete('/api/catalog/private/:id', deleteRoute)
    router.post('/api/catalog/private/:id/refresh', refreshPost)
    router.put('/api/catalog/private/:id/upload', uploadPut)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    delete process.env.NUXT_UPDATE_PUBKEY_FILE
    delete process.env.NUXT_SDK_DIR
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  beforeEach(() => {
    notified.length = 0
  })

  it('administrateur seul ; SDK pour operator', async () => {
    const k = newKey()
    expect((await call('GET', '/api/catalog/private', null)).status).toBe(401)
    for (const role of ['viewer', 'operator'] as const) {
      expect((await call('GET', '/api/catalog/private', role)).status).toBe(403)
      expect((await call('POST', '/api/catalog/private', role, { name: 'x', public_key: k.pem, fingerprint: k.fingerprint })).status).toBe(403)
      expect((await call('POST', '/api/catalog/private/fingerprint', role, { public_key: k.pem })).status).toBe(403)
    }
    expect((await call('GET', '/api/catalog/sdk', 'viewer')).status).toBe(403)
    expect((await call('GET', '/api/catalog/sdk', 'operator')).status).toBe(200)
    const list = await json<{ catalogs: unknown[], official_fingerprint: string }>(await call('GET', '/api/catalog/private', 'admin'))
    expect(list.catalogs).toEqual([])
    expect(list.official_fingerprint).toBe(official.fingerprint)
  })

  it('empreinte : aperçu sans effet, puis confirmation exigée', async () => {
    const k = newKey()
    const p = await call('POST', '/api/catalog/private/fingerprint', 'admin', { public_key: k.pem })
    expect(p.status).toBe(200)
    expect((await json<{ fingerprint: string }>(p)).fingerprint).toBe(k.fingerprint)
    expect((await db.pool.query('SELECT 1 FROM private_catalogs')).rowCount).toBe(0)
    const bad = await call('POST', '/api/catalog/private', 'admin', { name: 'equipe', public_key: k.pem, fingerprint: 'b'.repeat(64) })
    expect(bad.status).toBe(400)
    expect((await db.pool.query('SELECT 1 FROM private_catalogs')).rowCount).toBe(0)
  })

  it('clé privée, clé non Ed25519 et clé officielle refusées, jamais enregistrées', async () => {
    const k = newKey()
    const priv = await call('POST', '/api/catalog/private', 'admin', { name: 'fuite', public_key: k.privatePem, fingerprint: k.fingerprint })
    expect(priv.status).toBe(400)
    expect(await json(priv)).toMatchObject({ data: { code: 'E_PRIVCAT_KEY', reason: 'private-key' } })
    const pv = await call('POST', '/api/catalog/private/fingerprint', 'admin', { public_key: k.privatePem })
    expect(await json(pv)).toMatchObject({ data: { code: 'E_PRIVCAT_KEY', reason: 'private-key' } })
    const rsa = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' }).toString()
    expect(await json(await call('POST', '/api/catalog/private/fingerprint', 'admin', { public_key: rsa }))).toMatchObject({ data: { code: 'E_PRIVCAT_KEY', reason: 'not-ed25519' } })
    const off = await call('POST', '/api/catalog/private', 'admin', { name: 'officiel', public_key: official.pem, fingerprint: official.fingerprint })
    expect(await json(off)).toMatchObject({ data: { code: 'E_PRIVCAT_KEY', reason: 'official' } })
    expect((await db.pool.query('SELECT 1 FROM private_catalogs')).rowCount).toBe(0)
    // Rien de la clé privée nulle part en base (audit compris).
    const dump = await db.pool.query(`SELECT string_agg(details::text, ' ') AS t FROM audit_log`)
    expect(String(dump.rows[0]?.t ?? '')).not.toContain('PRIVATE KEY')
  })

  let catalogId = ''
  const key = newKey()

  it('ajout avec adresse : demande au helper, ligne et audit ; doublon refusé', async () => {
    const res = await call('POST', '/api/catalog/private', 'admin', { name: 'entreprise', public_key: key.pem, fingerprint: key.fingerprint, index_url: 'https://catalogue.exemple.test/scanoria' })
    expect(res.status).toBe(202)
    const body = await json<{ id: string, request_id: string }>(res)
    // Identifiant relu en base (jamais repris tel quel de la réponse HTTP pour écrire un fichier).
    catalogId = (await db.pool.query<{ id: string }>(`SELECT id::text FROM private_catalogs WHERE name = 'entreprise'`)).rows[0]!.id
    expect(body.id).toBe(catalogId)
    expect(body.request_id).toMatch(/^[0-9a-f-]{36}$/)
    const reqs = await requestsOf(catalogId)
    expect(reqs).toHaveLength(1)
    expect(reqs[0]!.params).toEqual({ catalog_id: catalogId })
    const files = await readdir(join(root, 'requests/incoming'))
    const doc = JSON.parse(await readFile(join(root, 'requests/incoming', files.find(f => f.includes(body.request_id))!), 'utf8'))
    expect(doc).toMatchObject({ type: 'set-private-catalog', params: { catalog_id: catalogId } })
    const row = (await db.pool.query<{ public_key: string }>('SELECT public_key FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]!
    expect(row.public_key).toContain('BEGIN PUBLIC KEY')
    expect((await db.pool.query(`SELECT 1 FROM audit_log WHERE action = 'catalog.private.add'`)).rowCount).toBe(1)
    expect((await call('POST', '/api/catalog/private', 'admin', { name: 'entreprise', public_key: newKey().pem, fingerprint: 'c'.repeat(64) })).status).toBe(400)
    const k2 = newKey()
    expect((await call('POST', '/api/catalog/private', 'admin', { name: 'entreprise', public_key: k2.pem, fingerprint: k2.fingerprint })).status).toBe(409)
    expect((await call('POST', '/api/catalog/private', 'admin', { name: 'autre', public_key: key.pem, fingerprint: key.fingerprint, index_url: 'http://catalogue.exemple.test/x' })).status).toBe(400)
  })

  it('résultat ok appliqué ; échec : last_error et alerte appliance.alert', async () => {
    const [r] = await requestsOf(catalogId)
    await finish(r!.id, 'ok', 'OK', { version: 3, action: 'published' })
    expect(await applyPrivateCatalogResults(db.pool)).toBe(1)
    expect(await applyPrivateCatalogResults(db.pool)).toBe(0)
    const row = (await db.pool.query('SELECT index_version::int AS v, last_error, last_refresh_at FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]
    expect(row).toMatchObject({ v: 3, last_error: null })
    expect(row.last_refresh_at).not.toBeNull()

    const ref = await call('POST', `/api/catalog/private/${catalogId}/refresh`, 'admin', {})
    expect(ref.status).toBe(202)
    const id = (await json<{ request_id: string }>(ref)).request_id
    await finish(id, 'error', 'E_PRIVCAT_SIGNATURE')
    await applyPrivateCatalogResults(db.pool)
    const failed = (await db.pool.query<{ last_error: string }>('SELECT last_error FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]!
    expect(failed.last_error).toMatch(/^E_PRIVCAT_SIGNATURE/)
    expect(notified.map(n => n.event)).toEqual(['appliance.alert'])
    expect(notified[0]!.data).toMatchObject({ facts: { catalog: 'entreprise', code: 'E_PRIVCAT_SIGNATURE' } })
  })

  it('changement de clé : confirmé, alerte, nouvelle vérification', async () => {
    const k2 = newKey()
    expect((await call('PATCH', `/api/catalog/private/${catalogId}`, 'admin', { public_key: k2.pem })).status).toBe(400)
    expect((await call('PATCH', `/api/catalog/private/${catalogId}`, 'admin', { public_key: k2.pem, fingerprint: key.fingerprint })).status).toBe(400)
    const res = await call('PATCH', `/api/catalog/private/${catalogId}`, 'admin', { public_key: k2.pem, fingerprint: k2.fingerprint })
    expect(res.status).toBe(202)
    expect(await json(res)).toMatchObject({ key_changed: true })
    expect(notified.map(n => n.event)).toEqual(['appliance.alert'])
    expect(notified[0]!.dedupKey).toContain('private-catalog-key')
    const row = (await db.pool.query('SELECT fingerprint, last_error FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]
    expect(row).toEqual({ fingerprint: k2.fingerprint, last_error: null })
  })

  it('module installé : liste, désactivation et retrait bloqués', async () => {
    await writeState([{ id: 'outil-maison', origin: 'private:entreprise' }, { id: 'gitleaks' }])
    const list = await json<{ catalogs: { id: string, installed: string[], origin: string }[] }>(await call('GET', '/api/catalog/private', 'admin'))
    expect(list.catalogs[0]).toMatchObject({ id: catalogId, origin: 'private:entreprise', installed: ['outil-maison'] })
    const off = await call('PATCH', `/api/catalog/private/${catalogId}`, 'admin', { enabled: false })
    expect(off.status).toBe(409)
    expect(await json(off)).toMatchObject({ data: { code: 'E_PRIVCAT_IN_USE', modules: ['outil-maison'] } })
    const del = await call('DELETE', `/api/catalog/private/${catalogId}`, 'admin')
    expect(del.status).toBe(409)
    expect(await json(del)).toMatchObject({ data: { code: 'E_PRIVCAT_IN_USE', modules: ['outil-maison'] } })
    expect((await db.pool.query('SELECT enabled FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]).toEqual({ enabled: true })
    await writeState([])
  })

  it('modules privés publiés : origine affichée, identifiant officiel jamais remplacé', async () => {
    await writeFile(join(root, 'catalog/private/modules.json'), JSON.stringify({
      schema: 1,
      catalogs: [{ id: catalogId, name: 'entreprise', fingerprint: 'd'.repeat(64), version: 3, generated_at: '2026-11-29T08:00:00Z', published_at: '2026-11-29T08:00:00Z', modules: 2 }],
      modules: [
        { id: 'outil-maison', name: 'Outil maison', type: 'scanner', version: '1.0.0', categories: ['sast'], image: IMAGE, license: { spdx: 'MIT', restrictions: 'none' }, resources: { min_ram_mb: 64, min_cpu: 1, disk_mb: 10 }, origin: 'private:entreprise', catalog_id: catalogId },
        { id: 'gitleaks', name: 'Faux gitleaks', type: 'scanner', version: '9.0.0', categories: ['secrets'], image: IMAGE, license: { spdx: 'MIT', restrictions: 'none' }, resources: { min_ram_mb: 64, min_cpu: 1, disk_mb: 10 }, origin: 'private:entreprise', catalog_id: catalogId },
        { id: 'usurpe', name: 'Usurpé', type: 'scanner', version: '1.0.0', origin: 'private:autre', catalog_id: catalogId },
      ],
    }))
    const list = await json<{ catalogs: { modules: { id: string, shadowed: boolean }[], published: { version: number } }[] }>(await call('GET', '/api/catalog/private', 'admin'))
    expect(list.catalogs[0]!.published.version).toBe(3)
    expect(list.catalogs[0]!.modules).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'outil-maison', shadowed: false }),
      expect.objectContaining({ id: 'gitleaks', shadowed: true }),
    ]))
    expect(list.catalogs[0]!.modules.map(m => m.id)).not.toContain('usurpe')
    const cat = await call('GET', '/api/catalog', 'viewer')
    expect(cat.status).toBe(200)
    const body = await json<{ modules: { id: string, origin: string, version: string }[], index: { shadowed: string[] } }>(cat)
    expect(body.modules.find(m => m.id === 'gitleaks')).toMatchObject({ origin: 'official', version: '8.30.1' })
    expect(body.modules.find(m => m.id === 'outil-maison')).toMatchObject({ origin: 'private:entreprise' })
    expect(body.index.shadowed).toEqual(['gitleaks'])
  })

  it('téléversement : archive rangée, demande avec upload_id ; corps vide refusé', async () => {
    expect((await call('PUT', `/api/catalog/private/${catalogId}/upload`, 'operator', undefined, Buffer.from('x'))).status).toBe(403)
    expect((await call('PUT', `/api/catalog/private/${catalogId}/upload`, 'admin', undefined, Buffer.alloc(0))).status).toBe(400)
    expect((await call('PUT', '/api/catalog/private/00000000-0000-4000-8000-000000000000/upload', 'admin', undefined, Buffer.from('x'))).status).toBe(404)
    const res = await call('PUT', `/api/catalog/private/${catalogId}/upload`, 'admin', undefined, Buffer.from('contenu tar'))
    expect(res.status).toBe(202)
    const body = await json<{ request_id: string, upload_id: string, size: number }>(res)
    expect(body.size).toBe(11)
    expect(await readFile(join(root, 'uploads', body.upload_id, 'catalog.tar'), 'utf8')).toBe('contenu tar')
    const reqs = await requestsOf(catalogId)
    expect(reqs.at(-1)!.params).toEqual({ catalog_id: catalogId, upload_id: body.upload_id })
  })

  it('rafraîchissement quotidien : seulement les catalogues à adresse, sans doublon', async () => {
    await db.pool.query(`UPDATE helper_requests SET status = 'ok', code = 'OK', created_at = now() - interval '2 days' WHERE type = 'set-private-catalog'`)
    await db.pool.query(`UPDATE private_catalogs SET last_refresh_at = now() - interval '2 days'`)
    const k = newKey()
    await call('POST', '/api/catalog/private', 'admin', { name: 'hors-ligne', public_key: k.pem, fingerprint: k.fingerprint })
    expect(await scheduleRefreshes(db.pool, cfg)).toBe(1)
    expect(await scheduleRefreshes(db.pool, cfg)).toBe(0)
    const auto = (await requestsOf(catalogId)).at(-1)!
    expect(auto.params).toMatchObject({ catalog_id: catalogId, auto: true })
    await privateCatalogsPass(db.pool, cfg)
  })

  it('retrait : désactivé, demande remove, ligne supprimée au résultat', async () => {
    const del = await call('DELETE', `/api/catalog/private/${catalogId}`, 'admin')
    expect(del.status).toBe(202)
    const id = (await json<{ request_id: string }>(del)).request_id
    expect((await db.pool.query('SELECT enabled FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]).toEqual({ enabled: false })
    // Refus du helper (module installé entre-temps) : catalogue réactivé.
    await finish(id, 'error', 'E_PRIVCAT_IN_USE', { modules: ['outil-maison'] })
    await applyPrivateCatalogResults(db.pool)
    expect((await db.pool.query('SELECT enabled FROM private_catalogs WHERE id = $1', [catalogId])).rows[0]).toEqual({ enabled: true })
    const again = await json<{ request_id: string }>(await call('DELETE', `/api/catalog/private/${catalogId}`, 'admin'))
    await finish(again.request_id, 'ok', 'OK', { action: 'removed' })
    await applyPrivateCatalogResults(db.pool)
    expect((await db.pool.query('SELECT 1 FROM private_catalogs WHERE id = $1', [catalogId])).rowCount).toBe(0)
    expect((await call('PATCH', `/api/catalog/private/${catalogId}`, 'admin', { enabled: true })).status).toBe(404)
    expect((await call('DELETE', '/api/catalog/private/pas-un-uuid', 'admin')).status).toBe(404)
  })

  it('SDK : installateur et liste JSON, copie de l’index officiel, aucune clé', async () => {
    const res = await call('GET', '/api/catalog/sdk?format=json', 'operator')
    const body = await json<{ version: string, files: { path: string }[] }>(res)
    expect(body.version).toBe('0.10.0')
    expect(body.files.map(f => f.path)).toEqual(['lib/build.py', 'scanoria-sdk', 'official-index.json'])
    const sh = await (await call('GET', '/api/catalog/sdk', 'operator')).text()
    expect(sh.startsWith('#!/bin/sh')).toBe(true)
    expect(sh).toContain('scanoria-sdk-0.10.0/scanoria-sdk')
    expect(sh).not.toContain('PRIVATE KEY')
    await rm(join(root, 'sdk/scanoria-sdk'))
    expect((await call('GET', '/api/catalog/sdk', 'operator')).status).toBe(503)
  })
})
