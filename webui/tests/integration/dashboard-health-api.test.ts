// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/dashboard/health contre un vrai PostgreSQL 16 : résultats ouverts
// des projets actifs seulement, dernier verdict de chaque projet, état publié
// et modules ; aucune donnée de projet dans la réponse ; connexion exigée.

import { randomBytes } from 'node:crypto'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'

describe.skipIf(!DATABASE_URL)('santé du tableau de bord (PostgreSQL réel)', () => {
  let h: Harness
  let viewer: Client
  const secretName = `Projet-Confidentiel-${randomBytes(4).toString('hex')}`
  const q = (sql: string, p: unknown[] = []) => h.db.pool.query(sql, p)

  async function project(slug: string, archived = false): Promise<string> {
    return (await q(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, archived_at)
      VALUES ($1, $2, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $3) RETURNING id`,
    [slug, slug === 'confidentiel' ? secretName : slug, archived ? new Date() : null])).rows[0].id as string
  }
  async function scan(projectId: string, n: number, verdict: string, hoursAgo: number) {
    await q(`INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at, verdict)
      VALUES ($1, $2, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', now() - make_interval(hours => $4), $3)`, [projectId, n, verdict, hoursAgo])
  }
  async function finding(projectId: string, severity: string, extra: { secret?: boolean, malicious?: boolean } = {}) {
    await q(`INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, secret_type, secret_state, malicious)
      VALUES ($1, $2, 'trivy', 'r', $3, $4, 'Titre-sensible', 'src/chemin-sensible.ts', $5, $6, $7)`,
    [projectId, randomBytes(32).toString('hex'), extra.secret ? 'secrets' : 'sca', severity, extra.secret ? 'aws' : null, extra.secret ? 'to-revoke' : null, !!extra.malicious])
  }

  beforeAll(async () => {
    h = await startHarness('dash-health')
    viewer = await h.login('dh-viewer', 'viewer')
    await writeFile(join(h.root, 'state.json'), JSON.stringify({
      version: 1, generated_at: new Date().toISOString(),
      services: { 'nginx.service': 'active', 'postgresql.service': 'failed' },
      disks: [{ mount: '/', size_mb: 40960, avail_mb: 20480 }],
      tls: { not_after: new Date(Date.now() + 90 * 86_400_000).toISOString() },
      selftest: { status: 'pass' },
    }))
    await h.setModules({
      modules: [{ id: 'trivy', version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null }],
      operations: [],
      feeds: [{ id: 'trivy-db', updated_at: null, size_mb: null, status: 'stale' }],
    }, { version: 1, modules: [] })
    const a = await project('confidentiel')
    const b = await project('autre')
    const old = await project('ancien', true)
    // Dernier verdict : a refusé (après un accepté), b accepté (après un refusé), projet archivé ignoré.
    await scan(a, 1, 'passed', 48)
    await scan(a, 2, 'failed', 1)
    await scan(b, 1, 'failed', 48)
    await scan(b, 2, 'passed', 2)
    await scan(old, 1, 'failed', 1)
    await finding(a, 'critical')
    await finding(a, 'high', { secret: true })
    await finding(b, 'high')
    await finding(old, 'critical', { malicious: true })
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  it('état critique, raisons classées, sans aucune donnée de projet', async () => {
    const res = await h.call('/api/dashboard/health', { client: viewer })
    expect(res.status).toBe(200)
    expect(res.data.level).toBe('critical')
    const codes = (res.data.reasons as { code: string }[]).map(r => r.code)
    expect(codes).toEqual(['services-failed', 'secrets', 'critical-findings', 'feeds-stale', 'gates-failed', 'backup-never', 'high-findings'])
    const byCode = Object.fromEntries((res.data.reasons as { code: string, params: unknown }[]).map(r => [r.code, r.params]))
    expect(byCode['critical-findings']).toEqual({ count: 1 })
    expect(byCode['high-findings']).toEqual({ count: 2 })
    expect(byCode['gates-failed']).toEqual({ count: 1, total: 2 })
    expect(byCode['services-failed']).toEqual({ count: 1, names: 'postgresql' })
    expect(codes).not.toContain('malicious')
    expect(res.text).not.toContain(secretName)
    expect(res.text).not.toContain('sensible')
  })

  it('connexion exigée', async () => {
    const res = await h.call('/api/dashboard/health')
    expect(res.status).toBe(401)
  })
})
