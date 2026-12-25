// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Routes du code et routes en ligne (1.6.9, T4) contre un vrai PostgreSQL 16 :
// routes de la dernière cartographie transmises au seul module online-check,
// bornées ; relevé enregistré avec l'analyse, rendu par la page, effacé avec elle.

import { copyFile, mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { ingestModuleOutputs } from '../../server/findings/ingest'
import { codeRoutes } from '../../server/online/routes'
import { scanJobSchema } from '../../server/scans/contract'

const RECORDED = new URL('../../../modules/online-check/tests/recorded.sarif', import.meta.url)

describe.skipIf(!DATABASE_URL)('routes du code et routes en ligne (PostgreSQL)', () => {
  let h: Harness
  let viewer: Client
  let dir: string
  let project: string
  let target: string
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)
  const surface = (routes: unknown[], openapi: unknown[] = [], commit = 'a', at = 'now()') => q(
    `INSERT INTO attack_surfaces (project_id, commit_sha, data, created_at) VALUES ($1, $2, $3, ${at})`, [project, commit.repeat(40), { routes, openapi }])
  const page = async () => (await h.call(`/api/applications/${target}`, { client: viewer })).data

  async function scan(moduleId: string, dast = true): Promise<string> {
    const id = (await q(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at, verdict, dast_target_id, dast_mode)
      VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM scans), 'dast', 50, 'main', (SELECT id FROM profiles WHERE slug = 'dast'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', now(), 'passed',
              $2::uuid, CASE WHEN $2::uuid IS NOT NULL THEN 'passive' END) RETURNING id::text`, [project, dast ? target : null])).rows[0].id as string
    await q(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'running')`, [id, moduleId])
    const res = await ingestModuleOutputs(h.db.pool, { scanId: id, moduleId, resultDir: dir, outputs: { sarif: 'online.sarif' }, categories: ['dast'] })
    expect(res.errors).toEqual([])
    return id
  }

  beforeAll(async () => {
    h = await startHarness('routes')
    viewer = await h.login('routes-viewer', 'viewer')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-routes-'))
    await copyFile(RECORDED, join(dir, 'online.sarif'))
    project = (await q(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id) VALUES ('portail', 'Portail', 'archive',
      (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0].id as string
    target = (await q(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, project_id, addresses, state)
      VALUES ('portail', 'https://portail.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', (SELECT min(id) FROM users), $1, '{192.0.2.10}'::inet[], 'active') RETURNING id::text`, [project])).rows[0].id as string
  }, 60_000)
  beforeEach(async () => {
    await q('DELETE FROM attack_surfaces')
  })
  afterAll(async () => {
    await h?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('dernière cartographie, sans doublon, avec les opérations OpenAPI du dépôt, au format du contrat', async () => {
    expect(await codeRoutes(h.db.pool, project)).toBeNull()
    await surface([{ method: 'GET', path: '/perimee' }], [], 'b', `now() - interval '1 day'`)
    await surface([{ method: 'GET', path: '/admin', auth: 'seen', file: 'a.ts', line: 3 }, { method: 'ANY', path: '/tout' }, { method: 'GET', path: '//ailleurs.exemple.test/' }, { method: 'GET', path: 'sans-barre' }],
      [{ method: 'GET', path: '/admin' }, { method: 'POST', path: '/articles' }])
    const routes = await codeRoutes(h.db.pool, project)
    expect(routes).toEqual({ commit: 'a'.repeat(40), items: [{ method: 'GET', path: '/admin', auth: 'seen' }, { method: 'ANY', path: '/tout' }, { method: 'POST', path: '/articles' }] })
    expect(scanJobSchema.shape.dast.unwrap().safeParse({ target_id: target, url: 'https://portail.exemple.test/', mode: 'passive', routes }).success).toBe(true)
  })

  it('bornées en nombre et en taille : une variable d\'environnement ne déborde pas', async () => {
    await surface(Array.from({ length: 400 }, (_, i) => ({ method: 'GET', path: `/${'é'.repeat(290)}${i}` })))
    const routes = await codeRoutes(h.db.pool, project)
    expect(routes!.items.length).toBeGreaterThan(100)
    expect(Buffer.byteLength(JSON.stringify(routes))).toBeLessThan(100 * 1024)
  })

  it('relevé du banc d\'essai : enregistré, rendu, effacé avec l\'analyse', async () => {
    expect((await page()).routes).toBeNull()
    expect((await page()).online_check).toBe(false)
    const id = await scan('online-check')
    const { routes } = await page()
    expect(routes).toMatchObject({ scan_id: id, declared: true, complete: true })
    expect(routes.code.find((r: { path: string }) => r.path === '/admin.html')).toMatchObject({ online: 'open', code: 'seen', flag: 'guard-missing-online' })
    expect(routes.code.find((r: { path: string }) => r.path === '/contact')).toMatchObject({ online: 'skipped', why: 'method' })
    const findings = (await q('SELECT severity FROM findings WHERE tool = $1', ['online-check'])).rows
    expect(findings.length).toBeGreaterThan(0)
    expect(findings.every(f => ['medium', 'low'].includes(f.severity))).toBe(true)
    await q('DELETE FROM scans WHERE id = $1', [id])
    expect((await q('SELECT 1 FROM dast_facts')).rowCount).toBe(0)
  })

  it('le même relevé écrit par un autre module, ou sans cible, n\'est pas gardé', async () => {
    await scan('zap')
    await scan('online-check', false)
    expect((await q('SELECT 1 FROM dast_facts')).rowCount).toBe(0)
    expect(JSON.parse(await readFile(join(dir, 'online.sarif'), 'utf8')).runs[0].properties.scanoria.online.routes).toBeTruthy()
  })
})
