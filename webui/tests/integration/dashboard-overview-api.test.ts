// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/dashboard/overview contre un vrai PostgreSQL 16 : résultats à
// corriger par gravité, projets par dernier verdict (mêmes décomptes que la
// santé globale), activité des analyses sur 24 heures, projets les plus exposés
// d'abord, dernières analyses ; projets archivés et exécutions de remédiation exclus ;
// connexion exigée.

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'

interface Row { id: string, name: string, verdict: string | null, verdict_at: string | null, open: number, critical: number, high: number, medium: number }
interface ScanRow { id: string, project_name: string, number: number, status: string, verdict: string | null, ref: string, profile: string, trigger: string, queued_at: string, started_at: string | null, finished_at: string | null }

describe.skipIf(!DATABASE_URL)('synthèse du tableau de bord (PostgreSQL réel)', () => {
  let h: Harness
  let viewer: Client
  const ids: Record<string, string> = {}
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)

  async function project(slug: string, archived = false): Promise<string> {
    const id = (await q(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, archived_at)
      VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $2) RETURNING id`,
    [slug, archived ? new Date() : null])).rows[0].id as string
    ids[slug] = id
    return id
  }
  async function scan(projectId: string, n: number, o: { status?: string, verdict?: string | null, hoursAgo?: number, trigger?: string } = {}) {
    const status = o.status ?? 'done'
    const finished = status === 'done' || status === 'error'
    await q(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, queued_at, started_at, finished_at, verdict)
      VALUES ($1, $2, $3, 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $4,
              now() - make_interval(hours => $5), CASE WHEN $4 <> 'queued' THEN now() - make_interval(hours => $5) END,
              CASE WHEN $6 THEN now() - make_interval(hours => $5) END, $7)`,
    [projectId, n, o.trigger ?? 'manual', status, o.hoursAgo ?? 1, finished, o.verdict === undefined ? (status === 'done' ? 'passed' : null) : o.verdict])
  }
  async function finding(projectId: string, severity: string, status = 'new') {
    await q(`INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, status)
      VALUES ($1, $2, 'trivy', 'r', 'sca', $3, 'Titre', 'src/a.ts', $4)`, [projectId, randomBytes(32).toString('hex'), severity, status])
  }

  beforeAll(async () => {
    h = await startHarness('dash-overview')
    viewer = await h.login('do-viewer', 'viewer')
    const alpha = await project('alpha')
    const beta = await project('beta')
    const gamma = await project('gamma')
    await project('delta')
    const old = await project('ancien', true)

    // alpha : refusé (après un accepté), le plus exposé. beta : accepté. gamma : non concluant. delta : jamais analysé.
    await scan(alpha, 1, { verdict: 'passed', hoursAgo: 48 })
    await scan(alpha, 2, { verdict: 'failed', hoursAgo: 3 })
    await scan(beta, 1, { verdict: 'passed', hoursAgo: 2 })
    await scan(gamma, 1, { verdict: 'inconclusive', hoursAgo: 30 })
    await scan(gamma, 2, { status: 'error', hoursAgo: 5 })
    await scan(gamma, 3, { status: 'running', hoursAgo: 0 })
    await scan(beta, 2, { status: 'queued', hoursAgo: 0 })
    // Hors décompte : exécution de remédiation, et projet archivé pour les verdicts.
    await scan(beta, 3, { trigger: 'remediation', hoursAgo: 1 })
    await scan(old, 1, { verdict: 'failed', hoursAgo: 40 })

    await finding(alpha, 'critical')
    await finding(alpha, 'high')
    await finding(alpha, 'medium')
    await finding(alpha, 'critical', 'fixed')
    await finding(beta, 'high')
    await finding(beta, 'high')
    await finding(beta, 'low', 'false-positive')
    await finding(gamma, 'medium')
    await finding(old, 'critical')
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  it('chiffres clés : résultats à corriger, projets par verdict, analyses sur 24 heures', async () => {
    const res = await h.call('/api/dashboard/overview', { client: viewer })
    expect(res.status).toBe(200)
    expect(res.data.findings).toMatchObject({ open: 6, critical: 1, high: 3, medium: 2, low: 0, info: 0, secrets: 0, malicious: 0 })
    expect(res.data.projects).toEqual({ total: 4, passed: 1, failed: 1, inconclusive: 1, never: 1 })
    // Terminées sur 24 h : alpha n° 2 et beta n° 1 (l'exécution de remédiation ne compte pas, alpha n° 1 et gamma n° 1 sont plus anciennes).
    expect(res.data.scans).toEqual({ running: 1, queued: 1, done_24h: 2, error_24h: 1 })
    expect(Number.isNaN(Date.parse(res.data.generated_at as string))).toBe(false)
  })

  it('mêmes décomptes de verdicts que la santé globale', async () => {
    const health = await h.call('/api/dashboard/health', { client: viewer })
    const byCode = Object.fromEntries((health.data.reasons as { code: string, params: unknown }[]).map(r => [r.code, r.params]))
    expect(byCode['gates-failed']).toEqual({ count: 1, total: 3 })
    expect(byCode['gates-inconclusive']).toEqual({ count: 1, total: 3 })
  })

  it('projets les plus exposés d’abord, avec leur dernier verdict ; projet archivé absent', async () => {
    const res = await h.call('/api/dashboard/overview', { client: viewer })
    const top = res.data.top_projects as Row[]
    expect(top.map(p => p.name)).toEqual(['alpha', 'beta', 'gamma', 'delta'])
    expect(top[0]).toMatchObject({ id: ids.alpha, verdict: 'failed', open: 3, critical: 1, high: 1, medium: 1 })
    expect(top[1]).toMatchObject({ verdict: 'passed', open: 2, critical: 0, high: 2 })
    expect(top[2]).toMatchObject({ verdict: 'inconclusive', open: 1 })
    expect(top[3]).toMatchObject({ verdict: null, verdict_at: null, open: 0 })
    expect(top[0]!.verdict_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/)
    expect(res.text).not.toContain('ancien')
  })

  it('dernières analyses : les plus récentes d’abord, sans les exécutions de remédiation, huit au plus', async () => {
    const res = await h.call('/api/dashboard/overview', { client: viewer })
    const scans = res.data.recent_scans as ScanRow[]
    expect(scans.length).toBeLessThanOrEqual(8)
    expect(scans.every(s => s.trigger !== 'remediation')).toBe(true)
    const times = scans.map(s => Date.parse(s.queued_at))
    expect([...times].sort((a, b) => b - a)).toEqual(times)
    const running = scans.find(s => s.status === 'running')!
    expect(running).toMatchObject({ project_name: 'gamma', number: 3, verdict: null, finished_at: null, ref: 'main', profile: 'rapide' })
    expect(Number.isNaN(Date.parse(running.started_at!))).toBe(false)
    expect(scans.find(s => s.status === 'queued')).toMatchObject({ project_name: 'beta', number: 2, started_at: null, finished_at: null })
    const failed = scans.find(s => s.project_name === 'alpha' && s.number === 2)!
    expect(failed).toMatchObject({ status: 'done', verdict: 'failed' })
    expect(Number.isNaN(Date.parse(failed.finished_at!))).toBe(false)
  })

  it('connexion exigée', async () => {
    const res = await h.call('/api/dashboard/overview')
    expect(res.status).toBe(401)
  })
})
