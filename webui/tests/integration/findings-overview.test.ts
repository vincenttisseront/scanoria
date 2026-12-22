// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vues d'ensemble des résultats (1.1), contre un vrai PostgreSQL 16 :
// regroupement par fichier, module ou gravité avec compteurs, sous les filtres
// de la liste ; tendance des résultats ouverts par projet et par jour.

import { createServer, type Server } from 'node:http'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import groups from '../../server/api/findings/groups.get'
import trend from '../../server/api/findings/trend.get'

describe.skipIf(!DATABASE_URL)('API des vues d’ensemble des résultats', () => {
  let db: TestDatabase
  let server: Server
  let base: string
  let userId = 0
  let projectA: string
  let projectB: string

  async function call(path: string, auth = true) {
    const res = await fetch(`${base}${path}`, { headers: auth ? { 'x-test-role': 'viewer' } : {} })
    return { status: res.status, data: await res.json().catch(() => ({})) as Record<string, unknown> }
  }

  async function project(slug: string): Promise<string> {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`,
      [slug],
    )).rows[0]!.id
  }

  async function finding(projectId: string, values: Record<string, unknown>): Promise<void> {
    const row: Record<string, unknown> = { tool: 'trivy', rule_id: 'r', category: 'sca', severity: 'high', title: 't', ...values }
    const cols = Object.keys(row)
    await db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')})`,
      [projectId, ...cols.map(c => row[c])],
    )
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url }))
    userId = Number((await createUser(db.pool, { username: 'viewer', role: 'viewer', password: 'viewer-long-password' })).id)
    projectA = await project('alpha')
    projectB = await project('beta')
    const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString()
    await finding(projectA, { path: 'src/a.ts', tool: 'opengrep', category: 'sast', severity: 'critical', created_at: daysAgo(10) })
    await finding(projectA, { path: 'src/a.ts', tool: 'opengrep', category: 'sast', severity: 'low', created_at: daysAgo(3) })
    await finding(projectA, { path: null, package: JSON.stringify({ ecosystem: 'npm', name: 'minimist', version: '1.2.5' }), created_at: daysAgo(20) })
    // Corrigé il y a 5 jours : ouvert de J-15 à J-6.
    await finding(projectA, { path: 'src/b.ts', severity: 'medium', status: 'fixed', status_at: daysAgo(5), created_at: daysAgo(15) })
    await finding(projectB, { path: 'main.go', tool: 'gitleaks', category: 'secrets', severity: 'high', created_at: daysAgo(1) })
    await finding(projectB, { path: 'main.go', severity: 'info', created_at: daysAgo(1) })

    const app = createApp()
    app.use(defineEventHandler((event) => {
      if (getHeader(event, 'x-test-role')) event.context.auth = { user: { id: userId, username: 'viewer', displayName: null, role: 'viewer', locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/findings/groups', groups)
    router.get('/api/findings/trend', trend)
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
  })

  it('authentification exigée, regroupement validé', async () => {
    expect((await call('/api/findings/groups?by=file', false)).status).toBe(401)
    expect((await call('/api/findings/groups')).status).toBe(400)
    expect((await call('/api/findings/groups?by=owner')).status).toBe(400)
  })

  it('par fichier : compteurs par gravité, paquet à défaut de chemin, plus graves d’abord', async () => {
    const r = await call('/api/findings/groups?by=file&status=new,confirmed')
    expect(r.status).toBe(200)
    const g = r.data.groups as { key: string, total: number, critical: number, low: number, high: number }[]
    expect(g.map(x => x.key)).toEqual(['src/a.ts', 'main.go', 'minimist@1.2.5'])
    expect(g[0]).toMatchObject({ total: 2, critical: 1, low: 1 })
    expect(r.data.total_groups).toBe(3)
  })

  it('par module et par gravité, sous les filtres de la liste', async () => {
    const tools = (await call(`/api/findings/groups?by=tool&view=all&project_id=${projectA}`)).data.groups as { key: string, total: number }[]
    expect(tools).toEqual([expect.objectContaining({ key: 'opengrep', total: 2 }), expect.objectContaining({ key: 'trivy', total: 2 })])
    const sev = (await call('/api/findings/groups?by=severity&status=new')).data.groups as { key: string, total: number }[]
    expect(sev.map(x => x.key)).toEqual(['critical', 'high', 'low', 'info'])
  })

  it('tendance : un point par jour, résultats ouverts à la fin de chaque jour', async () => {
    expect((await call('/api/findings/trend?days=3')).status).toBe(400)
    const r = await call('/api/findings/trend')
    expect(r.status).toBe(200)
    const days = r.data.days as string[]
    expect(days).toHaveLength(30)
    const projects = r.data.projects as { project_id: string, open: number[], severe: number[] }[]
    // Projet A d'abord : un critique aujourd'hui.
    expect(projects.map(p => p.project_id)).toEqual([projectA, projectB])
    const a = projects[0]!
    expect(a.open.at(-1)).toBe(3)
    expect(a.severe.at(-1)).toBe(2)
    // Il y a 8 jours : minimist, le critique et le corrigé encore ouvert.
    expect(a.open.at(-9)).toBe(3)
    expect(a.open.at(-25)).toBe(0)
    // Les résultats « info » ne comptent pas.
    expect(projects[1]!.open.at(-1)).toBe(1)
  })
})
