// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.26, contre un vrai PostgreSQL 16 : le bruit des tests (analyse de code de
// gravité moyenne ou moins dans les fichiers de tests) est masqué par défaut
// de la liste, des regroupements, de la synthèse et de la tendance, compté à
// part, affichable, et visible d'office pour un projet dont le gate compte les
// tests ; motifs SQL identiques à isTestPath. Une analyse de branche ne corrige
// pas un résultat encore présent sur la branche par défaut.

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { findingsSummary, listFindings } from '../../server/findings/triage'
import { findingTrends, groupFindings } from '../../server/findings/overview'
import { finalizeScanFindings } from '../../server/findings/ingest'
import { testPathSql } from '../../server/findings/test-noise'
import { isTestPath } from '../../shared/test-paths'

describe.skipIf(!DATABASE_URL)('bruit des tests (PostgreSQL réel)', () => {
  let db: TestDatabase
  let noisy: string
  let counting: string

  async function project(slug: string, gate = 'defaut'): Promise<string> {
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, default_branch)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = $2), 'main') RETURNING id`,
      [slug, gate],
    )).rows[0]!.id
  }

  async function finding(projectId: string, values: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'bandit', rule_id: 'B101', category: 'sast', severity: 'low', title: 'assert_used', ...values }
    const cols = Object.keys(row)
    return (await db.pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')})
       VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`,
      [projectId, ...cols.map(c => row[c])],
    )).rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    // Gate qui compte les tests : réactivation par projet.
    await db.pool.query(`INSERT INTO gates (slug, builtin, rules) SELECT 'avec-tests', false, rules || '{"count_test_paths": true}' FROM gates WHERE slug = 'defaut'`)
    noisy = await project('bruyant')
    counting = await project('compte-tests', 'avec-tests')
    for (let i = 0; i < 5; i++) await finding(noisy, { path: `tests/test_api_${i}.py` })
    await finding(noisy, { path: 'app/conftest.py', severity: 'medium', rule_id: 'B108' })
    await finding(noisy, { path: 'src/app.py' }) // hors tests : affiché
    await finding(noisy, { path: 'tests/test_shell.py', severity: 'high', rule_id: 'B602' }) // grave : affiché
    await finding(noisy, { path: 'tests/fixtures/.env', tool: 'gitleaks', category: 'secrets', severity: 'high', secret_type: 'aws' }) // secret : affiché
    await finding(noisy, { path: 'tests/requirements.txt', tool: 'osv-scanner', category: 'sca', severity: 'medium' }) // dépendance : affichée
    await finding(noisy, { path: 'tests/test_old.py', status: 'fixed' }) // corrigé : hors compteur ouvert
    await finding(counting, { path: 'tests/test_x.py' })
  })

  afterAll(async () => {
    await db?.drop()
  })

  it('motifs SQL identiques à isTestPath', async () => {
    const paths = [
      'tests/test_a.py', 'src/tests/x.py', 'Tests/A.cs', 'pkg/foo_test.go', 'app/conftest.py', 'web/a.spec.ts', 'web/a.test.mjs',
      'src/main/java/FooTest.java', 'src/__tests__/a.js', './test/a.rb', 'testdata/x.json', 'C:\\repo\\tests\\a.py',
      'src/app.py', 'src/contest.py', 'src/latest/a.py', 'src/attestation.ts', 'docs/testing.md', 'spec.ts', 'src/protest_x.py',
    ]
    const r = await db.pool.query<{ p: string, t: boolean }>(
      `SELECT p, ${testPathSql('p')} AS t FROM unnest($1::text[]) AS p`, [paths])
    for (const row of r.rows) expect([row.p, row.t]).toEqual([row.p, isTestPath(row.p)])
    expect(r.rows.filter(x => x.t).length).toBeGreaterThan(8)
  })

  it('liste : masqués par défaut, comptés à part, affichables', async () => {
    const base = { project_id: noisy, status: ['new', 'confirmed'], limit: 50, offset: 0 }
    const hidden = await listFindings(db.pool, base)
    expect(hidden.total).toBe(4)
    expect(hidden.tests_hidden).toBe(6)
    expect(hidden.items.map(i => i.path).sort()).toEqual(['src/app.py', 'tests/fixtures/.env', 'tests/requirements.txt', 'tests/test_shell.py'])
    const only = await listFindings(db.pool, { ...base, tests: 'only' })
    expect(only.total).toBe(6)
    expect(only.tests_hidden).toBe(0)
    expect((await listFindings(db.pool, { ...base, tests: 'show' })).total).toBe(10)
    // Groupés (F16) : un groupe recoupé n'est masqué que si tous ses membres sont du bruit.
    expect((await listFindings(db.pool, { ...base, grouped: true })).tests_hidden).toBe(6)
    await finding(noisy, { path: 'tests/test_mix.py', correlation_key: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' })
    await finding(noisy, { path: 'src/mix.py', tool: 'opengrep', correlation_key: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' })
    const g = await listFindings(db.pool, { ...base, grouped: true })
    expect([g.total, g.tests_hidden]).toEqual([5, 6])
    await db.pool.query(`DELETE FROM findings WHERE correlation_key = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'`)
  })

  it('projet qui compte les tests : affichés d’office', async () => {
    const r = await listFindings(db.pool, { project_id: counting, limit: 50, offset: 0 })
    expect(r.total).toBe(1)
    expect(r.tests_hidden).toBe(0)
  })

  it('synthèse, regroupements et tendance sans le bruit des tests', async () => {
    const s = (await findingsSummary(db.pool)).find(p => p.project_id === noisy)!
    expect(s.open).toBe(4)
    expect(s.low).toBe(1)
    expect(s.tests_hidden).toBe(6)
    expect((await findingsSummary(db.pool)).find(p => p.project_id === counting)!.open).toBe(1)
    const g = await groupFindings(db.pool, 'tool', { project_id: noisy, status: ['new', 'confirmed'] })
    expect(g.groups.find(x => x.key === 'bandit')?.total).toBe(2)
    const t = (await findingTrends(db.pool, 7)).projects.find(p => p.project_id === noisy)!
    expect(t.open.at(-1)).toBe(4)
  })

  it('une branche ne corrige pas un résultat encore présent sur la branche par défaut', async () => {
    const p = await project('branches')
    let n = 0
    const scan = async (ref: string) => {
      const id = (await db.pool.query<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, job_id, started_at)
         VALUES ($1, $2, 'manual', 50, $3, $4, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', $5, now())
         RETURNING id`, [p, ++n, ref, randomBytes(20).toString('hex'), crypto.randomUUID()])).rows[0]!.id
      await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'osv-scanner', '1.0.0', 'ok')`, [id])
      return id
    }
    const see = (scanId: string, findingId: string) => db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, findingId])
    const finish = (id: string) => db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [id])
    const onMain = await finding(p, { tool: 'osv-scanner', category: 'sca', severity: 'high', path: 'requirements.txt' })
    const onBranchOnly = await finding(p, { tool: 'osv-scanner', category: 'sca', severity: 'high', path: 'extra.txt' })
    const main = await scan('main')
    await see(main, onMain)
    await finish(main)
    const b1 = await scan('feat/x')
    await see(b1, onMain)
    await see(b1, onBranchOnly)
    await finish(b1)
    // La branche corrige les deux ; seul celui qui n'est pas sur main passe « corrigé ».
    const b2 = await scan('feat/x')
    const out = await finalizeScanFindings(db.pool, b2, { complete: true })
    expect(out.fixedCount).toBe(1)
    const st = await db.pool.query<{ id: string, status: string }>('SELECT id, status FROM findings WHERE id = ANY($1::uuid[])', [[onMain, onBranchOnly]])
    expect(Object.fromEntries(st.rows.map(r => [r.id, r.status]))).toEqual({ [onMain]: 'new', [onBranchOnly]: 'fixed' })
    // Sur la branche par défaut, la correction s'applique comme avant.
    await finish(b2)
    const m2 = await scan('main')
    expect((await finalizeScanFindings(db.pool, m2, { complete: true })).fixedCount).toBe(1)
    await finish(m2)
    // La dernière analyse de main sans l'outil ne compte pas : on remonte à celle où il a tourné.
    await db.pool.query(`UPDATE findings SET status = 'new' WHERE id = $1`, [onMain])
    const m3 = await scan('main')
    await see(m3, onMain)
    await finish(m3)
    const m4 = await scan('main')
    await db.pool.query(`UPDATE scan_modules SET module_id = 'gitleaks' WHERE scan_id = $1`, [m4])
    await finish(m4)
    const b3 = await scan('feat/y')
    await see(b3, onMain)
    await finish(b3)
    const b4 = await scan('feat/y')
    expect((await finalizeScanFindings(db.pool, b4, { complete: true })).fixedCount).toBe(0)
  })
})
