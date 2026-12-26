// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DAST côté worker (0.10, chantier A, § 6.5, contrats 49 et 50) contre
// PostgreSQL : sans cible, les modules dast ne sont pas planifiés et la
// catégorie est « non applicable » (jamais absente) ; avec cible, le plan
// fige la cible et le mode (G11) et la tâche porte le bloc dast, avec
// l'authentification déchiffrée au dernier moment ; une cible suspendue
// entre la mise en file et la tâche n'est plus transmise.

import { randomBytes, randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadWorkerConfig, type WorkerConfig } from '../../server/scans/config'
import { enqueueScan } from '../../server/scans/enqueue'
import { defaultIntegrations, type Integrations } from '../../server/scans/integrations'
import { ScanWorker } from '../../server/scans/worker'
import { parsePlan } from '../../server/scans/plan'
import type { ScanJob } from '../../server/scans/contract'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { decryptSecret } from '../../server/utils/secrets'
import { createDastTarget, setDastTargetState } from '../../server/dast/targets'

const DIGEST = `sha256:${'d'.repeat(64)}`

describe.skipIf(!DATABASE_URL)('DAST dans le worker (PostgreSQL réel, faux runner)', () => {
  let db: TestDatabase
  let root: string
  let cfg: WorkerConfig
  let paths: { modulesStateFile: string, catalogIndexFile: string }
  let admin: number
  const integrations: Integrations = { ...defaultIntegrations, decryptSecret: (d, id) => decryptSecret(d, id) }
  const worker = () => new ScanWorker(db.pool, cfg, paths, integrations, () => {})
  const actor = () => ({ type: 'user' as const, userId: admin, username: 'admin', ip: '192.0.2.1' })

  async function newProject(): Promise<string> {
    const slug = `p-${randomUUID().slice(0, 8)}`
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
       VALUES ($1, $1, 'git', 'https://forge.exemple.test/exemple/' || $1 || '.git', 'main',
               (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`, [slug])).rows[0]!.id
  }
  async function job(): Promise<ScanJob> {
    const dir = join(cfg.scansDir, 'jobs', 'incoming')
    const [f] = (await readdir(dir)).sort((a, b) => a.localeCompare(b))
    const out = JSON.parse(await readFile(join(dir, f!), 'utf8')) as ScanJob
    await rm(join(dir, f!))
    return out
  }
  async function target(projectId: string, auth?: string) {
    const { target: t } = await createDastTarget(db.pool, {
      name: `c-${randomBytes(3).toString('hex')}`, url: 'https://recette.exemple.test/', owner: 'Équipe', attestation: 'Autorisé par le propriétaire.',
      projectId, attestedBy: admin, ...(auth ? { auth: { header: 'Cookie', value: auth } } : {}),
    }, actor())
    await db.pool.query(`UPDATE dast_targets SET addresses = '{192.0.2.10}'::inet[] WHERE id = $1`, [t.id])
    return t
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-dast-worker-'))
    for (const d of ['scans/jobs/tmp', 'scans/jobs/incoming', 'scans/results', 'logs', 'requests/incoming', 'requests/tmp']) await mkdir(join(root, d), { recursive: true })
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    cfg = {
      ...loadWorkerConfig({}),
      scansDir: join(root, 'scans'), runnerStateFile: join(root, 'runner.json'), scanLogsDir: join(root, 'logs'),
      heartbeatFile: join(root, 'console', 'worker.json'), retryBaseS: 0, resultMarginS: 60,
    }
    paths = { modulesStateFile: join(root, 'modules-state.json'), catalogIndexFile: join(root, 'catalog-index.json') }
    const mod = (id: string, categories: string[], network = 'none') => ({
      id, name: id, type: 'scanner', version: '1.0.0', categories, license: { spdx: 'Apache-2.0', restrictions: 'none' },
      image: `ghcr.io/exemple/${id}@${DIGEST}`, requires: { modules: [], feeds: [] }, conflicts: [],
      outputs: { sarif: { path: '/out/result.sarif', version: '2.1.0' } },
      scan: { inputs: ['repo', 'archive'], command: ['x'], timeout_s: 600, network },
    })
    await writeFile(paths.catalogIndexFile, JSON.stringify({
      schema: 1, version: 28, generated_at: '2026-11-29T00:00:00Z', packs: [],
      modules: [mod('gitleaks', ['secrets']), mod('zap', ['dast'], 'target'), mod('nuclei', ['dast'], 'target'), mod('online-check', ['dast'], 'target')],
    }))
    await writeFile(paths.modulesStateFile, JSON.stringify({
      version: 1, updated_at: '2026-11-29T08:00:00Z', operations: [],
      modules: ['gitleaks', 'zap', 'nuclei', 'online-check'].map(id => ({ id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: '2026-11-29T08:00:00Z', options: {}, testbed: null, route: null, last_error: null })),
    }))
    await writeFile(cfg.runnerStateFile, JSON.stringify({ slots: 4, busy: 0, updated_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z') }))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests') }))
    admin = Number((await createUser(db.pool, { username: 'admin', role: 'admin', password: 'admin-long-password' })).id)
  })

  afterAll(async () => {
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  beforeEach(async () => {
    await db.pool.query(`UPDATE scans SET status = 'cancelled' WHERE status IN ('queued', 'dispatched', 'running', 'ingesting')`)
    const dir = join(cfg.scansDir, 'jobs', 'incoming')
    for (const f of await readdir(dir)) await rm(join(dir, f))
  })

  it('release sans cible : modules dast non planifiés, catégorie non applicable', async () => {
    const p = await newProject()
    const s = await enqueueScan(db.pool, { projectId: p, ref: 'v1.0.0', trigger: 'release', profileSlug: 'release' })
    expect(await worker().dispatchOne()).toBe('dispatched')
    const j = await job()
    expect(j.modules.map(m => m.id)).toEqual(['gitleaks'])
    expect(j.dast).toBeUndefined()
    const row = (await db.pool.query<{ plan: unknown, coverage: { gaps: unknown[] } }>('SELECT plan, coverage FROM scans WHERE id = $1', [s.scanId])).rows[0]!
    const plan = parsePlan(row.plan)!
    expect(plan.dast).toBeUndefined()
    expect(plan.gaps).toContainEqual({ kind: 'not-applicable', category: 'dast', module: null, reason: 'no-dast-target' })
    expect(plan.gaps.some(g => g.category === 'dast' && g.reason === 'no-module')).toBe(false)
  })

  it('release avec cible : plan figé, bloc dast et authentification déchiffrée au dernier moment', async () => {
    const p = await newProject()
    const cookie = `session=${randomBytes(16).toString('hex')}`
    const t = await target(p, cookie)
    const s = await enqueueScan(db.pool, { projectId: p, ref: 'v1.0.0', trigger: 'release', profileSlug: 'release' })
    expect(await worker().dispatchOne()).toBe('dispatched')
    const j = await job()
    expect(j.modules.map(m => m.id).sort((a, b) => a.localeCompare(b))).toEqual(['gitleaks', 'nuclei', 'online-check', 'zap'])
    expect(j.dast).toEqual({ target_id: t.id, url: t.url, mode: 'passive', auth_header: `Cookie: ${cookie}`, version: { files: [] } })
    const row = (await db.pool.query<{ plan: unknown }>('SELECT plan FROM scans WHERE id = $1', [s.scanId])).rows[0]!
    const plan = parsePlan(row.plan)!
    expect(plan.dast).toEqual({ target_id: t.id, mode: 'passive' })
    // L'authentification n'est jamais figée dans le plan.
    expect(JSON.stringify(row.plan)).not.toContain(cookie)
  })

  it('1.6.9 : routes du code du projet transmises avec la cible', async () => {
    const p = await newProject()
    const t = await target(p)
    await db.pool.query(`INSERT INTO attack_surfaces (project_id, commit_sha, data) VALUES ($1, $2, $3)`, [p, 'a'.repeat(40), { routes: [{ method: 'GET', path: '/admin', auth: 'seen' }] }])
    await enqueueScan(db.pool, { projectId: p, ref: 'main', trigger: 'dast', profileSlug: 'dast', requestedBy: admin, dast: { targetId: t.id, mode: 'passive' } })
    expect(await worker().dispatchOne()).toBe('dispatched')
    expect((await job()).dast?.routes).toEqual({ commit: 'a'.repeat(40), items: [{ method: 'GET', path: '/admin', auth: 'seen' }] })
  })

  it('1.6.17 : contrôle ciblé, Nuclei seul avec ses CVE ; test complet, CVE suivies en plus', async () => {
    const p = await newProject()
    const t = await target(p)
    const dast = { targetId: t.id, mode: 'passive' as const }
    await enqueueScan(db.pool, { projectId: p, ref: 'main', trigger: 'dast', profileSlug: 'dast', dast: { ...dast, cves: ['CVE-2026-1001'] } })
    expect(await worker().dispatchOne()).toBe('dispatched')
    const targeted = await job()
    expect(targeted.modules.map(m => m.id)).toEqual(['nuclei'])
    const plan = (await db.pool.query<{ plan: { gaps: unknown[] } }>('SELECT plan FROM scans WHERE dast_cves IS NOT NULL')).rows[0]!.plan
    expect(plan.gaps).toEqual([])
    expect(targeted.dast?.cves).toEqual({ only: true, items: ['CVE-2026-1001'] })
    await db.pool.query(`UPDATE scans SET status = 'cancelled' WHERE status = 'dispatched'`)
    for (const f of await readdir(join(cfg.scansDir, 'jobs', 'incoming'))) await rm(join(cfg.scansDir, 'jobs', 'incoming', f))
    await db.pool.query(`INSERT INTO dast_cve_checks (target_id, cve) VALUES ($1, 'CVE-2026-1002')`, [t.id])
    await enqueueScan(db.pool, { projectId: p, ref: 'main', trigger: 'dast', profileSlug: 'dast', dast })
    expect(await worker().dispatchOne()).toBe('dispatched')
    const full = await job()
    expect(full.modules.map(m => m.id).filter(id => id !== 'gitleaks').sort((a, b) => a.localeCompare(b))).toEqual(['nuclei', 'online-check', 'zap'])
    expect(full.dast?.cves).toEqual({ only: false, items: ['CVE-2026-1002'] })
  })

  it('cible suspendue après la mise en file : bloc dast retiré (le runner rend les modules non concluants)', async () => {
    const p = await newProject()
    const t = await target(p)
    await enqueueScan(db.pool, { projectId: p, ref: 'main', trigger: 'dast', profileSlug: 'dast', requestedBy: admin, dast: { targetId: t.id, mode: 'passive' } })
    await setDastTargetState(db.pool, t.id, 'suspended', actor())
    expect(await worker().dispatchOne()).toBe('dispatched')
    const j = await job()
    expect(j.modules.map(m => m.id).sort((a, b) => a.localeCompare(b))).toEqual(['nuclei', 'online-check', 'zap'])
    expect(j.dast).toBeUndefined()
  })
})
