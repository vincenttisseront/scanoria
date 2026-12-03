// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/activity (1.1.8) contre un vrai PostgreSQL : tentatives
// gardées et en cours, curseur, sorties réservées aux opérateurs, masquage.

import { randomBytes, randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, toNodeListener, type EventHandler } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'

// Faux jeton généré à l'exécution : aucun motif de secret dans le dépôt.
const FAKE_GH = `gh${'p'}_${randomBytes(24).toString('hex').slice(0, 36)}`
const line = (seq: number, ev: string, extra: Record<string, unknown> = {}) =>
  `${JSON.stringify({ seq, ts: `2026-12-03T10:00:0${seq}.000Z`, lvl: 'info', ev, ...extra })}\n`

describe.skipIf(!DATABASE_URL)('journal d\'activité (API, PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let server: Server
  let base: string
  let role: 'viewer' | 'operator' | null = 'operator'
  let projectId: string, profileId: string, gateId: string
  let n = 0

  async function scan(status: string, attempt: number, jobId: string | null) {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, attempt, job_id)
       VALUES ($1, $2, 'manual', 50, 'main', $3, $4, $5, $6, $7) RETURNING id`,
      [projectId, ++n, profileId, gateId, status, attempt, jobId])).rows[0]!.id
  }
  const get = async (path: string) => {
    const res = await fetch(`${base}${path}`)
    return { status: res.status, body: res.status === 200 ? await res.json() : null, headers: res.headers }
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-activity-'))
    process.env.SCANORIA_SCAN_LOGS_DIR = join(root, 'scan-logs')
    process.env.SCANORIA_SCANS_DIR = join(root, 'scans')
    await mkdir(join(root, 'scan-logs'), { recursive: true })
    await mkdir(join(root, 'scans', 'results'), { recursive: true })
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url }))
    const ids = (await db.pool.query<{ p: string, g: string }>(
      `SELECT (SELECT id FROM profiles WHERE slug = 'rapide') AS p, (SELECT id FROM gates WHERE slug = 'defaut') AS g`)).rows[0]!
    profileId = ids.p
    gateId = ids.g
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('alpha', 'Alpha', 'archive', $1, $2) RETURNING id`,
      [profileId, gateId])).rows[0]!.id
    const app = createApp()
    app.use(defineEventHandler((event) => {
      if (role) event.context.auth = { user: { id: 1, username: 'ops', displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/scans/:id/activity', (await import('../../server/api/scans/[id]/activity.get')).default as EventHandler)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    delete process.env.SCANORIA_SCAN_LOGS_DIR
    delete process.env.SCANORIA_SCANS_DIR
    if (server) {
      server.closeAllConnections()
      await new Promise(resolve => server.close(resolve))
    }
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('anonyme refusé, identifiant invalide ou inconnu : 404, requête invalide : 400', async () => {
    role = null
    expect((await get(`/api/scans/${randomUUID()}/activity`)).status).toBe(401)
    role = 'viewer'
    expect((await get('/api/scans/pas-un-uuid/activity')).status).toBe(404)
    expect((await get(`/api/scans/${randomUUID()}/activity`)).status).toBe(404)
    const id = await scan('done', 1, null)
    expect((await get(`/api/scans/${id}/activity?offset=-1`)).status).toBe(400)
  })

  it('analyse sans journal : aucune tentative, fin de flux', async () => {
    role = 'viewer'
    const id = await scan('done', 1, null)
    const r = await get(`/api/scans/${id}/activity`)
    expect(r.status).toBe(200)
    expect(r.headers.get('cache-control')).toBe('no-store')
    expect(r.body).toEqual({ attempts: [], attempt: null, events: [], next: 0, eof: true, live: false })
  })

  it('tentative gardée puis tentative en cours, curseur et sorties réservées aux opérateurs', async () => {
    const job = randomUUID()
    const id = await scan('running', 2, job)
    await mkdir(join(root, 'scan-logs', id), { recursive: true })
    await writeFile(join(root, 'scan-logs', id, 'activity-1.jsonl'),
      line(1, 'job.start') + line(2, 'module.end', { lvl: 'error', mod: 'trivy', data: { code: 'E_TIMEOUT' } }))
    await mkdir(join(root, 'scans', 'results', job), { recursive: true })
    await writeFile(join(root, 'scans', 'results', job, 'activity.jsonl'),
      line(1, 'job.start') + line(2, 'out', { lvl: 'debug', mod: 'gitleaks', text: `Authorization: Bearer ${FAKE_GH}` }) + '{"seq":3')

    role = 'operator'
    const first = await get(`/api/scans/${id}/activity`)
    expect(first.body).toMatchObject({ attempts: [1, 2], attempt: 1, eof: true, live: true })
    expect(first.body.events.map((e: { ev: string }) => e.ev)).toEqual(['job.start', 'module.end'])

    const cur = await get(`/api/scans/${id}/activity?attempt=2`)
    expect(cur.body.attempt).toBe(2)
    expect(cur.body.events.map((e: { ev: string }) => e.ev)).toEqual(['job.start', 'out'])
    expect(JSON.stringify(cur.body)).not.toContain(FAKE_GH)
    // La dernière ligne incomplète n'est pas rendue : le curseur s'arrête avant elle.
    expect(cur.body.next).toBe(Buffer.byteLength(line(1, 'job.start') + line(2, 'out', { lvl: 'debug', mod: 'gitleaks', text: `Authorization: Bearer ${FAKE_GH}` })))
    const again = await get(`/api/scans/${id}/activity?attempt=2&offset=${cur.body.next}`)
    expect(again.body.events).toEqual([])

    role = 'viewer'
    const viewer = await get(`/api/scans/${id}/activity?attempt=2`)
    expect(viewer.body.events.map((e: { ev: string }) => e.ev)).toEqual(['job.start'])

    const none = await get(`/api/scans/${id}/activity?attempt=7&offset=12`)
    expect(none.body).toMatchObject({ attempt: 7, events: [], next: 12, eof: true })
  })

  it('tentative en cours dont le fichier du runner a disparu : fin de flux', async () => {
    role = 'operator'
    const id = await scan('cancelled', 1, randomUUID())
    const r = await get(`/api/scans/${id}/activity`)
    expect(r.body).toMatchObject({ attempts: [1], attempt: 1, events: [], next: 0, eof: true, live: false })
  })
})
