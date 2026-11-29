// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Export DefectDojo (0.10, chantier B) contre PostgreSQL et un faux
// DefectDojo : file posée seulement si le module exporte, produit par projet
// et engagement par analyse, reprise après une réponse perdue, recul, 20
// essais puis « failed », relance par un administrateur, état sans jeton.
// L'export ne touche jamais au statut ni au verdict de l'analyse.

import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeDojo, type FakeDojo } from '../helpers/fake-dojo'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { encryptSecret } from '../../server/utils/secrets'
import { DOJO_SETTING, EXPORTED_TRIGGERS, MAX_ATTEMPTS, dojoModule, enqueueDojoExport, exportPass, resolveTarget, type DojoTarget, type ModuleView } from '../../server/dojo/export'
import type { Role } from '#shared/schemas'
import statusGet from '../../server/api/system/defectdojo/index.get'
import retryPost from '../../server/api/system/defectdojo/exports/[scanId]/retry.post'

const HOST = 'defectdojo.analyse.exemple.test'
const ACTIVE: ModuleView = { installed: true, active: true, exportEnabled: true, url: `https://${HOST}` }

describe.skipIf(!DATABASE_URL)('dojo-export : export vers DefectDojo (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let server: Server
  let base: string
  let project: string
  let token: string
  let dojo: FakeDojo
  let target: DojoTarget
  let number = 0
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }

  async function call(path: string, role: Role, method = 'GET') {
    const res = await fetch(`${base}${path}`, { method, headers: { 'x-test-role': role } })
    const text = await res.text()
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- réponses JSON lues librement par les assertions
    let data: Record<string, any> = {}
    try {
      data = JSON.parse(text)
    }
    catch { /* corps vide */ }
    return { status: res.status, data, text }
  }

  async function scan(opts: { status?: string, trigger?: string, findings?: number, finishedAgoS?: number } = {}): Promise<string> {
    number++
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, finished_at)
       VALUES ($1, $2, $3, 50, 'main', $4, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'),
               $5, 'passed', now() - make_interval(secs => $6)) RETURNING id::text`,
      [project, number, opts.trigger ?? 'manual', randomBytes(20).toString('hex'), opts.status ?? 'done', opts.finishedAgoS ?? 3600])).rows[0]!.id
    for (let i = 0; i < (opts.findings ?? 2); i++) {
      const f = (await db.pool.query<{ id: string }>(
        `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, message, path, status, secret_type)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'src/a.ts', 'new', $9) RETURNING id::text`,
        [project, randomBytes(32).toString('hex'), i === 0 ? 'gitleaks' : 'semgrep', `r-${i}`, i === 0 ? 'secrets' : 'sast', i === 0 ? 'critical' : 'medium',
          i === 0 ? 'Secret détecté' : 'Injection', i === 0 ? `valeur scn_${randomBytes(20).toString('hex')}` : 'message', i === 0 ? 'generic-api-key' : null])).rows[0]!.id
      await db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [id, f])
    }
    return id
  }

  const row = async (scanId: string) => (await db.pool.query<{ status: string, attempts: number, product_id: string, engagement_id: string | null, last_error: string | null }>(
    'SELECT status, attempts, product_id::text, engagement_id::text, last_error FROM defectdojo_exports WHERE scan_id = $1', [scanId])).rows[0]

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-dojo-'))
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url,
      NUXT_CATALOG_INDEX_FILE: join(root, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'modules-state.json'),
      NUXT_PUBLIC_FILES_DIR: join(root, 'public'),
    }))
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    project = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch)
       VALUES ('app', 'App', 'git', 'https://forge.exemple.test/equipe/app.git', (SELECT id FROM profiles WHERE slug = 'rapide'),
               (SELECT id FROM gates WHERE slug = 'defaut'), 'main') RETURNING id::text`)).rows[0]!.id
    token = randomBytes(20).toString('hex')
    dojo = fakeDojo(HOST, token)
    target = { base: new URL(`https://${HOST}`), token, transport: dojo.transport }

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/system/defectdojo', statusGet)
    router.post('/api/system/defectdojo/exports/:scanId/retry', retryPost)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('module lu dans l\'état publié ; jeton rangé par la mise en service exigé', async () => {
    expect(await dojoModule()).toEqual({ installed: false, active: false, exportEnabled: false, url: null })
    await writeFile(join(root, 'modules-state.json'), JSON.stringify({ modules: [{
      id: 'defectdojo', version: '3.5.300', type: 'service', status: 'healthy', enabled: true, installed_at: null,
      options: { export: true }, testbed: null, route: { hostname: HOST, url: `https://${HOST}` },
    }] }))
    expect(await dojoModule()).toEqual(ACTIVE)
    expect(await resolveTarget(db.pool, { module: ACTIVE })).toBeNull()
    const cid = await encryptSecret(db.pool, { kind: 'dojo-token', value: token })
    await db.pool.query('INSERT INTO appliance_settings (key, value) VALUES ($1, to_jsonb($2::text))', [DOJO_SETTING, cid])
    const t = await resolveTarget(db.pool, { module: ACTIVE, transport: dojo.transport })
    expect(t?.token).toBe(token)
    expect(await resolveTarget(db.pool, { module: { ...ACTIVE, exportEnabled: false } })).toBeNull()
    expect(await resolveTarget(db.pool, { module: { ...ACTIVE, url: `http${''}://${HOST}` } })).toBeNull()
  })

  it('file : analyses terminées seulement, pas les essais, une seule ligne par analyse, rien sans module', async () => {
    const done = await scan()
    expect(await enqueueDojoExport(db.pool, done, { module: { ...ACTIVE, exportEnabled: false } })).toBe(false)
    expect(await enqueueDojoExport(db.pool, done, { module: ACTIVE })).toBe(true)
    expect(await enqueueDojoExport(db.pool, done, { module: ACTIVE })).toBe(false)
    expect(await row(done)).toMatchObject({ status: 'pending', attempts: 0, product_id: '0' })
    expect(await enqueueDojoExport(db.pool, await scan({ status: 'error' }), { module: ACTIVE })).toBe(false)
    // Essais de version (F13) et vérifications de correctif (I4) : jamais exportés.
    expect(EXPORTED_TRIGGERS).not.toContain('trial')
    expect(EXPORTED_TRIGGERS).not.toContain('verify')
    const rel = await scan({ trigger: 'release' })
    expect(await enqueueDojoExport(db.pool, rel, { module: ACTIVE })).toBe(true)
    await db.pool.query('DELETE FROM defectdojo_exports')
  })

  it('envoi : produit par projet, engagement par analyse, résumé sans valeur de secret ; analyse inchangée', async () => {
    const a = await scan()
    const b = await scan()
    await enqueueDojoExport(db.pool, a, { module: ACTIVE })
    await enqueueDojoExport(db.pool, b, { module: ACTIVE })
    const before = (await db.pool.query('SELECT status, verdict FROM scans WHERE id = $1', [a])).rows[0]
    expect(await exportPass(db.pool, { target })).toEqual({ sent: 2, failed: 0 })
    expect(dojo.products).toHaveLength(1)
    expect(dojo.products[0]!.name).toBe('app')
    expect(dojo.engagements).toHaveLength(2)
    expect(dojo.imports).toHaveLength(2)
    const report = dojo.imports[0]!.report
    expect(report.findings).toHaveLength(2)
    expect(JSON.stringify(report)).not.toMatch(/scn_[0-9a-f]{40}/)
    expect(report.findings.map(f => f.severity).sort((x, y) => String(x).localeCompare(String(y)))).toEqual(['Critical', 'Medium'])
    expect(await row(a)).toMatchObject({ status: 'sent', attempts: 1, last_error: null })
    expect(Number((await row(a))!.product_id)).toBe(dojo.products[0]!.id)
    expect((await db.pool.query('SELECT status, verdict FROM scans WHERE id = $1', [a])).rows[0]).toEqual(before)
    // Déjà envoyées : la passe suivante ne fait rien.
    expect(await exportPass(db.pool, { target })).toEqual({ sent: 0, failed: 0 })
  })

  it('réponse d\'import perdue : reprise sans second import dans le même engagement', async () => {
    const s = await scan()
    await enqueueDojoExport(db.pool, s, { module: ACTIVE })
    dojo.loseImportResponse = true
    const imports = dojo.imports.length
    expect(await exportPass(db.pool, { target })).toEqual({ sent: 0, failed: 1 })
    expect(await row(s)).toMatchObject({ status: 'pending', attempts: 1, last_error: 'E_DOJO_UNREACHABLE' })
    expect((await row(s))!.engagement_id).not.toBeNull()
    // Recul : pas avant une minute après l'essai.
    expect(await exportPass(db.pool, { target })).toEqual({ sent: 0, failed: 0 })
    expect(await exportPass(db.pool, { target, now: Date.now() + 61_000 })).toEqual({ sent: 1, failed: 0 })
    expect(dojo.imports.length).toBe(imports + 1)
  })

  it('20 essais au plus puis « failed » ; relance par un administrateur ; état sans jeton', async () => {
    const s = await scan({ finishedAgoS: 30 * 86400 })
    await enqueueDojoExport(db.pool, s, { module: ACTIVE })
    dojo.failNext = { status: 502, count: 1000 }
    let now = Date.now()
    for (let i = 0; i < MAX_ATTEMPTS + 3; i++) {
      await exportPass(db.pool, { target, now })
      now += 7 * 3600_000
    }
    expect(await row(s)).toMatchObject({ status: 'failed', attempts: MAX_ATTEMPTS, last_error: 'E_DOJO_RESPONSE' })
    dojo.failNext = null

    const st = await call('/api/system/defectdojo', 'admin')
    expect(st.status).toBe(200)
    expect(st.text).not.toContain(token)
    expect(st.data).toMatchObject({ installed: true, export_enabled: true, token: true })
    expect(st.data.counts.failed).toBe(1)
    expect(st.data.exports.find((e: { scan_id: string }) => e.scan_id === s)).toMatchObject({ status: 'failed', project_slug: 'app', attempts: MAX_ATTEMPTS })
    for (const role of ['viewer', 'operator'] as const) {
      expect((await call('/api/system/defectdojo', role)).status).toBe(403)
      expect((await call(`/api/system/defectdojo/exports/${s}/retry`, role, 'POST')).status).toBe(403)
    }
    expect((await call(`/api/system/defectdojo/exports/${s}/retry`, 'admin', 'POST')).status).toBe(200)
    expect((await call(`/api/system/defectdojo/exports/${s}/retry`, 'admin', 'POST')).status).toBe(409)
    expect((await call('/api/system/defectdojo/exports/pas-un-uuid/retry', 'admin', 'POST')).status).toBe(404)
    expect(await row(s)).toMatchObject({ status: 'pending', attempts: 0 })
    expect(await exportPass(db.pool, { target })).toEqual({ sent: 1, failed: 0 })
    const audit = await db.pool.query(`SELECT 1 FROM audit_log WHERE action = 'defectdojo.retry' AND target_id = $1`, [s])
    expect(audit.rowCount).toBe(1)
  })

  it('jeton refusé par DefectDojo : code seul, aucun texte de l\'amont', async () => {
    const s = await scan()
    await enqueueDojoExport(db.pool, s, { module: ACTIVE })
    expect(await exportPass(db.pool, { target: { ...target, token: 'f'.repeat(40) } })).toEqual({ sent: 0, failed: 1 })
    expect((await row(s))!.last_error).toBe('E_DOJO_AUTH')
    expect(await exportPass(db.pool, { target: null })).toEqual({ sent: 0, failed: 0 })
  })
})
