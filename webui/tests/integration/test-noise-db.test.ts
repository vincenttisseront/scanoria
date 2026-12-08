// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.26, contre un vrai PostgreSQL 16 : le bruit des tests (analyse de code de
// gravité moyenne ou moins dans les fichiers de tests) est masqué par défaut
// de la liste, des regroupements, de la synthèse et de la tendance, compté à
// part, affichable, et visible d'office pour un projet dont le gate compte les
// tests ; motifs SQL identiques à isTestPath. Une analyse de branche ne corrige
// pas un résultat encore présent sur la branche par défaut. 1.1.31 : correction
// outil par outil, et bruit des tests fermé (rouvert si le gate compte les tests).

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { findingsSummary, listFindings } from '../../server/findings/triage'
import { findingTrends, groupFindings } from '../../server/findings/overview'
import { finalizeScanFindings } from '../../server/findings/ingest'
import { closeTestNoise, testPathSql } from '../../server/findings/test-noise'
import { isTestPath } from '../../shared/test-paths'
import { hashPassword } from '../../server/utils/password'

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
  it('1.1.31 : un outil qui n’a pas tourné à l’analyse précédente ne bloque plus la correction', async () => {
    const p = await project('outil-par-outil')
    let n = 0
    const scan = async (modules: Record<string, string>) => {
      const id = (await db.pool.query<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, job_id, started_at)
         VALUES ($1, $2, 'manual', 50, 'main', $3, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', $4, now())
         RETURNING id`, [p, ++n, randomBytes(20).toString('hex'), crypto.randomUUID()])).rows[0]!.id
      for (const [m, st] of Object.entries(modules)) {
        await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', $3)`, [id, m, st])
      }
      return id
    }
    const see = (scanId: string, findingId: string) => db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, findingId])
    const finish = (id: string) => db.pool.query(`UPDATE scans SET status = 'done', finished_at = now() WHERE id = $1`, [id])
    const status = async (id: string) => (await db.pool.query<{ status: string }>('SELECT status FROM findings WHERE id = $1', [id])).rows[0]!.status
    const vuln = await finding(p, { tool: 'trivy', category: 'sca', severity: 'high', path: 'package-lock.json' })
    const leak = await finding(p, { tool: 'gitleaks', category: 'secrets', severity: 'high', path: 'a.env', secret_type: 'aws' })
    // 1 : les deux outils voient leur résultat.
    const s1 = await scan({ trivy: 'ok', gitleaks: 'ok' })
    await see(s1, vuln)
    await see(s1, leak)
    await finish(s1)
    // 2 : profil rapide sans Trivy, gitleaks en échec : rien n'est corrigé.
    const s2 = await scan({ gitleaks: 'error' })
    expect((await finalizeScanFindings(db.pool, s2, { complete: true })).fixedCount).toBe(0)
    await finish(s2)
    // 3 : Trivy repasse et ne voit plus rien, gitleaks en délai dépassé : seul Trivy corrige.
    const s3 = await scan({ trivy: 'ok', gitleaks: 'timeout' })
    expect((await finalizeScanFindings(db.pool, s3, { complete: true })).fixedCount).toBe(1)
    expect([await status(vuln), await status(leak)]).toEqual(['fixed', 'new'])
    await finish(s3)
    // 4 : sortie de gitleaks en erreur : jamais corrigé ; 5 : gitleaks lu sans le secret : corrigé.
    const s4 = await scan({ gitleaks: 'ok' })
    await db.pool.query(`UPDATE scans SET coverage = '{"gaps": [{"kind": "output-error", "module": "gitleaks"}]}' WHERE id = $1`, [s4])
    expect((await finalizeScanFindings(db.pool, s4, { complete: true })).fixedCount).toBe(0)
    await finish(s4)
    // La sortie en erreur de s4 ne dit pas « absent » : la référence de gitleaks reste s1.
    const s5 = await scan({ gitleaks: 'ok' })
    expect((await finalizeScanFindings(db.pool, s5, { complete: true })).fixedCount).toBe(1)
    expect(await status(leak)).toBe('fixed')
    // Analyse incomplète (runner en erreur) : rien n'est corrigé.
    await db.pool.query(`UPDATE findings SET status = 'new' WHERE id = $1`, [leak])
    await finish(s5)
    await see(s5, leak)
    const s6 = await scan({ gitleaks: 'ok' })
    expect((await finalizeScanFindings(db.pool, s6, { complete: false })).fixedCount).toBe(0)
  })

  it('1.1.31 : le bruit des tests est fermé, reste consultable et se rouvre si le gate compte les tests', async () => {
    const p = await project('fermeture-tests')
    const noise = await finding(p, { path: 'tests/test_a.py' })
    const confirmed = await finding(p, { path: 'tests/test_b.py', status: 'confirmed' })
    const real = await finding(p, { path: 'src/a.py' })
    const grave = await finding(p, { path: 'tests/test_c.py', severity: 'high' })
    const secret = await finding(p, { path: 'tests/.env', tool: 'gitleaks', category: 'secrets', severity: 'low', secret_type: 'aws' })
    const st = async () => Object.fromEntries((await db.pool.query<{ id: string, status: string, auto_closed: string | null }>(
      'SELECT id, status, auto_closed FROM findings WHERE project_id = $1', [p])).rows.map(r => [r.id, `${r.status}${r.auto_closed ? `:${r.auto_closed}` : ''}`]))
    expect(await closeTestNoise(db.pool, p)).toEqual({ closed: 1, reopened: 0 })
    expect(await closeTestNoise(db.pool, p)).toEqual({ closed: 0, reopened: 0 })
    expect(await st()).toEqual({ [noise]: 'false-positive:tests', [confirmed]: 'confirmed', [real]: 'new', [grave]: 'new', [secret]: 'new' })
    // Plus compté comme ouvert, mais toujours visible avec le bouton des tests.
    const base = { project_id: p, status: ['new', 'confirmed'], limit: 50, offset: 0 }
    const open = await listFindings(db.pool, base)
    expect([open.total, open.tests_hidden]).toEqual([3, 2])
    const only = await listFindings(db.pool, { ...base, tests: 'only' })
    expect(only.items.map(i => [i.path, i.status, i.auto_closed ?? null]).sort()).toEqual([
      ['tests/test_a.py', 'false-positive', 'tests'], ['tests/test_b.py', 'confirmed', null]])
    const sum = (await findingsSummary(db.pool)).find(x => x.project_id === p)!
    expect([sum.open, sum.tests_hidden]).toEqual([3, 2])
    // Gravité relevée : rouvert.
    await db.pool.query(`UPDATE findings SET severity = 'high' WHERE id = $1`, [noise])
    expect(await closeTestNoise(db.pool, p)).toEqual({ closed: 0, reopened: 1 })
    expect((await st())[noise]).toBe('new')
    await db.pool.query(`UPDATE findings SET severity = 'low' WHERE id = $1`, [noise])
    await closeTestNoise(db.pool, p)
    // Gate qui compte les tests : rouvert.
    await db.pool.query(`UPDATE projects SET gate_id = (SELECT id FROM gates WHERE slug = 'avec-tests') WHERE id = $1`, [p])
    expect(await closeTestNoise(db.pool)).toMatchObject({ reopened: 1 })
    await db.pool.query(`UPDATE projects SET gate_id = (SELECT id FROM gates WHERE slug = 'defaut') WHERE id = $1`, [p])
    await closeTestNoise(db.pool)
    expect((await st())[noise]).toBe('false-positive:tests')
    // Rouvert à la main : la marque disparaît et l'appliance ne le referme plus.
    const human = (await db.pool.query<{ id: number }>(`INSERT INTO users (username, role, password_hash) VALUES ('rev', 'operator', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
    await db.pool.query(`UPDATE findings SET status = 'new', status_by = $2 WHERE id = $1`, [noise, human])
    expect((await st())[noise]).toBe('new')
    expect(await closeTestNoise(db.pool, p)).toEqual({ closed: 0, reopened: 0 })
  })
})
