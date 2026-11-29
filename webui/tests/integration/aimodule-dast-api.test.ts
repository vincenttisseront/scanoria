// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (chantier D, K9–K11) contre un vrai PostgreSQL 16 : les sorties des
// modules DAST par IA (scan.network target+ai-relay ; SARIF enregistrés de
// modules/<id>/tests) sont ingérées comme résultats IA (origin = 'ai',
// gravité informative, aucun fichier), écartées du verdict tant qu'une
// personne ne les a pas confirmées ; seule une personne operator ou plus
// confirme (jamais un compte agent), et c'est tracé dans l'audit ; aucun
// secret de la cible n'entre en base.

import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, request, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { evaluateGate } from '../../server/gates/evaluate'
import type { Role } from '#shared/schemas'
import aiConfirm from '../../server/api/findings/[id]/ai-confirm.post'

const REPO = join(__dirname, '..', '..', '..')
const MODULES = ['garak', 'promptfoo', 'xalgorix'] as const

describe.skipIf(!DATABASE_URL)('modules DAST par IA : résultats IA (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let projectId: string
  let scanId: string
  let server: Server
  let sock: string
  const users: Record<Role | 'agent', number> = { viewer: 0, operator: 0, admin: 0, agent: 0 }

  function confirm(id: string, role: Role | 'agent'): Promise<{ status: number, data: Record<string, unknown> }> {
    return new Promise((resolve, reject) => {
      const req = request({ socketPath: sock, path: `/api/findings/${id}/ai-confirm`, method: 'POST', headers: { 'x-test-role': role } }, (res) => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(c))
        res.on('end', () => {
          let data = {}
          try {
            data = JSON.parse(Buffer.concat(chunks).toString('utf8'))
          }
          catch {
            // corps vide
          }
          resolve({ status: res.statusCode ?? 0, data })
        })
      })
      req.on('error', reject)
      req.end()
    })
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-aimodule-dast-'))
    await writeFile(join(root, 'catalog-index.json'), JSON.stringify({ schema: 1, version: 1, modules: [
      { id: 'garak', version: '0.17.1', categories: ['dast'], scan: { network: 'target+ai-relay' } },
      { id: 'promptfoo', version: '0.126.0', categories: ['dast'], scan: { network: 'target+ai-relay' } },
      { id: 'xalgorix', version: '4.6.194', categories: ['dast'], scan: { network: 'target+ai-relay' } },
    ] }))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_CATALOG_INDEX_FILE: join(root, 'catalog-index.json') }))
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    users.agent = Number((await createUser(db.pool, { username: 'agent', role: 'admin', password: 'agent-long-password' })).id)
    await db.pool.query(`UPDATE users SET kind = 'agent' WHERE id = $1`, [users.agent])
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('assistant', 'Assistant LLM', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`,
    )).rows[0]!.id
    scanId = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at)
       VALUES ($1, 1, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(), now())
       RETURNING id`, [projectId],
    )).rows[0]!.id
    for (const m of MODULES) {
      await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'ok')`, [scanId, m])
    }
    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | 'agent' | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role: role === 'agent' ? 'admin' : role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.post('/api/findings/:id/ai-confirm', aiConfirm)
    app.use(router)
    server = createServer(toNodeListener(app))
    sock = join(root, 'api.sock')
    await new Promise<void>(resolve => server.listen(sock, resolve))
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('ingestion des SARIF enregistrés : résultats IA, gravité informative, sans fichier', async () => {
    const resultDir = join(root, 'results', scanId)
    for (const m of MODULES) {
      await mkdir(join(resultDir, m), { recursive: true })
      await writeFile(join(resultDir, m, `${m}.sarif`), await readFile(join(REPO, 'modules', m, 'tests', 'recorded.sarif')))
      const out = await ingestModuleOutputs(db.pool, { scanId, moduleId: m, resultDir, outputs: { sarif: `${m}/${m}.sarif` }, aiRelay: true })
      expect(out.errors).toEqual([])
    }
    await finalizeScanFindings(db.pool, scanId, { complete: true })
    const { rows } = await db.pool.query<{ tool: string, origin: string, severity: string, path: string | null, n: number }>(
      `SELECT tool, origin, severity, path, count(*)::int AS n FROM findings GROUP BY 1, 2, 3, 4 ORDER BY 1`)
    expect(rows.map(r => [r.tool, r.origin, r.severity, r.path])).toEqual([
      ['garak', 'ai', 'info', null], ['promptfoo', 'ai', 'info', null], ['xalgorix', 'ai', 'info', null],
    ])
    expect(rows.find(r => r.tool === 'garak')!.n).toBe(3)
  })

  it('aucun secret de la cible en base', async () => {
    const { rows } = await db.pool.query(`SELECT row_to_json(f)::text AS t FROM findings f`)
    for (const r of rows) {
      expect(r.t).not.toContain('jeton-factice-a-masquer')
      expect(r.t).not.toMatch(/Bearer [A-Za-z0-9._-]{8,}/)
    }
  })

  it('verdict : les constats IA non confirmés n’y entrent pas', async () => {
    const v = await evaluateGate(db.pool, scanId)
    expect(v.counts.critical + v.counts.high + v.counts.medium).toBe(0)
    expect(v.reasons.filter(r => r.blocking)).toEqual([])
  })

  it('confirmation : viewer et compte agent (même admin) refusés, operator humain accepté et tracé', async () => {
    const xss = (await db.pool.query<{ id: string }>(`SELECT id FROM findings WHERE rule_id = 'xalgorix/cwe-79'`)).rows[0]!.id
    expect((await confirm(xss, 'viewer')).status).toBe(403)
    expect((await confirm(xss, 'agent')).status).toBe(403)
    const ok = await confirm(xss, 'operator')
    expect(ok.status).toBe(200)
    expect(ok.data).toMatchObject({ confirmed: true, confirmed_by: 'operator' })
    const audit = await db.pool.query(`SELECT action, target_id FROM audit_log WHERE action = 'finding.ai-confirm'`)
    expect(audit.rows).toEqual([{ action: 'finding.ai-confirm', target_id: xss }])
    const st = await db.pool.query(`SELECT status, severity FROM findings WHERE id = $1`, [xss])
    expect(st.rows[0]).toEqual({ status: 'confirmed', severity: 'high' })
  })

  it('confirmé : le constat entre dans le verdict suivant, les autres restent dehors', async () => {
    const v = await evaluateGate(db.pool, scanId)
    expect(v.counts.high).toBe(1)
    expect(v.counts.critical + v.counts.medium).toBe(0)
  })
})
