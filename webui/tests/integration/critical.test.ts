// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) contre PostgreSQL : zones critiques enregistrées après le verdict
// depuis le dossier de résultats (paths.txt, surface-index), clé « critical »
// de .scanoria.yml, score par résultat de l'analyse, tri par défaut relevé par
// la criticité, vue du projet ; analyse sans résultat lisible ignorée, calcul
// rejoué remplacé, jamais d'exception.

import { randomBytes, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type pg from 'pg'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { recordCriticality, readTreePaths } from '../../server/critical/record'
import { criticalView, findingAttackPaths } from '../../server/critical/view'
import { listFindings } from '../../server/findings/triage'

const SURFACE = readFileSync(fileURLToPath(new URL('../../../modules/surface-index/tests/recorded.sarif', import.meta.url)), 'utf8')
const DIGEST = `sha256:${'e'.repeat(64)}`

describe.skipIf(!DATABASE_URL)('chemin critique (P1, PostgreSQL réel)', () => {
  let db: TestDatabase
  let pool: pg.Pool
  let dir: string
  let scansDir: string
  let project: string
  let scanNo = 0

  async function scanWith(opts: { paths?: string | null, surface?: boolean, source?: string, reach?: unknown }): Promise<{ scanId: string, jobId: string, commit: string }> {
    const jobId = randomUUID()
    const commit = randomBytes(20).toString('hex')
    const scanId = (await pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, job_id, finished_at)
       SELECT $1, $2, 'manual', 50, 'main', $3, profile_id, gate_id, 'done', 'passed', $4, now() FROM projects WHERE id = $1 RETURNING id::text`,
      [project, ++scanNo, commit, jobId])).rows[0]!.id
    const d = join(scansDir, 'results', jobId)
    mkdirSync(join(d, 'surface-index'), { recursive: true })
    if (opts.paths != null) writeFileSync(join(d, 'paths.txt'), opts.paths)
    const modules = []
    if (opts.surface) {
      writeFileSync(join(d, 'surface-index', 'surface.sarif'), SURFACE)
      writeFileSync(join(d, 'surface-index', 'module.log'), 'ok\n')
      modules.push({
        id: 'surface-index', version: '1.0.0', status: 'ok', error: null, image_digest: DIGEST, feeds: [],
        started_at: '2026-12-12T10:00:00Z', finished_at: '2026-12-12T10:00:05Z', exit_code: 0,
        outputs: { sarif: 'surface-index/surface.sarif' }, log: 'surface-index/module.log',
      })
    }
    if (opts.reach) {
      mkdirSync(join(d, 'reach-index'), { recursive: true })
      writeFileSync(join(d, 'reach-index', 'reach.sarif'), JSON.stringify(opts.reach))
      modules.push({
        id: 'reach-index', version: '1.0.0', status: 'ok', error: null, image_digest: DIGEST, feeds: [],
        started_at: '2026-12-12T10:00:00Z', finished_at: '2026-12-12T10:00:05Z', exit_code: 0,
        outputs: { sarif: 'reach-index/reach.sarif' }, log: null,
      })
    }
    writeFileSync(join(d, 'result.json'), JSON.stringify({
      schema: 1, id: jobId, scan_id: scanId, status: 'ok', error: null,
      started_at: '2026-12-12T10:00:00Z', finished_at: '2026-12-12T10:01:00Z',
      source: { kind: opts.source ?? 'archive', commit: null, history: 'none', files: 9, bytes: 100, skipped: [] },
      modules,
    }))
    return { scanId, jobId, commit }
  }

  async function finding(scanId: string, over: { path?: string | null, severity?: string, category?: string, title: string, tool?: string, cwe?: string[], secret_type?: string }): Promise<string> {
    const id = (await pool.query<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, start_line, last_scan_id, first_scan_id, cwe, secret_type)
       VALUES ($1, $2, $8, 'r', $3, $4, $5, $6, 1, $7, $7, $9, $10) RETURNING id::text`,
      [project, randomBytes(32).toString('hex'), over.category ?? 'sast', over.severity ?? 'medium', over.title, over.path ?? null, scanId,
        over.tool ?? 'opengrep', over.cwe ?? [], over.secret_type ?? null])).rows[0]!.id
    await pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scanId, id])
    return id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    pool = db.pool
    dir = mkdtempSync(join(tmpdir(), 'scanoria-critical-'))
    scansDir = join(dir, 'scans')
    mkdirSync(join(scansDir, 'results'), { recursive: true })
    project = (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('alpha', 'alpha', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0]!.id
  })

  afterAll(async () => {
    if (dir) rmSync(dir, { recursive: true, force: true })
    await db?.drop()
  })

  const edge = (from: string, to: string) => ({
    ruleId: 'reach-index/local', properties: { module: to },
    locations: [{ physicalLocation: { artifactLocation: { uri: from }, region: { startLine: 2 } } }],
  })

  it('lit paths.txt borné et sans chemin hors du dépôt', async () => {
    const { jobId } = await scanWith({ paths: 'a.py\n/etc/passwd\n../x\nb/../c\n\nsrc/auth/login.py\n' })
    expect(await readTreePaths(scansDir, jobId)).toEqual(['a.py', 'src/auth/login.py'])
    const none = await scanWith({ paths: null })
    expect(await readTreePaths(scansDir, none.jobId)).toBeNull()
  })

  const configAt = (key: string) => pool.query(`UPDATE projects SET config_state = $2 WHERE id = $1`, [project, JSON.stringify({
    version: 1, status: 'ok', read_at: '2026-12-12T10:00:00Z', read_key: key, sha256: null, issues: [], config_key: key, requests: null,
    config: { version: 1, critical: { add: [{ path: 'src/pay/**', zone: 'Z3', reason: 'Paiements' }] } },
  })])

  it('enregistre zones et scores, relève le tri, alimente la vue', async () => {
    const { scanId, commit } = await scanWith({ paths: 'src/auth/login.py\nsrc/pay/charge.py\nsrc/util.py\n.github/workflows/ci.yml\n', surface: true })
    await configAt(commit)
    const high = await finding(scanId, { path: 'src/util.py', severity: 'high', title: 'hors zone' })
    const med = await finding(scanId, { path: 'src/auth/login.py', severity: 'medium', title: 'auth' })
    const pay = await finding(scanId, { path: 'src/pay/charge.py', severity: 'low', title: 'paiement' })
    const ci = await finding(scanId, { path: '.github/workflows/ci.yml', severity: 'high', category: 'secrets', title: 'secret ci' })
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)

    const scores = Object.fromEntries((await pool.query<{ finding_id: string, score: number | null, zones: string[] }>(
      'SELECT finding_id::text, score, zones FROM finding_criticality WHERE scan_id = $1', [scanId])).rows.map(r => [r.finding_id, [r.score, r.zones]]))
    expect(scores[high]).toEqual([0, []])
    expect(scores[med]).toEqual([2, ['Z2']])
    expect(scores[pay]).toEqual([2, ['Z3']])
    expect(scores[ci]).toEqual([3, ['Z6']])

    const list = await listFindings(pool, { project_id: project, limit: 10, offset: 0 } as Parameters<typeof listFindings>[1])
    expect(list.items.map(i => i.title)).toEqual(['secret ci', 'auth', 'hors zone', 'paiement'])
    expect(list.items.find(i => i.id === med)).toMatchObject({ criticality: 2, critical_zones: ['Z2'] })

    const view = await criticalView(pool, project)
    expect(view.run?.scan_id).toBe(scanId)
    expect(view.run?.coverage).toMatchObject({ tree_listed: true, surface: true, reach: false })
    expect(view.zones.find(z => z.zone === 'Z3')?.items).toContainEqual({ path: 'src/pay/charge.py', purl: null, signal: 'config', source: 'config' })
    expect(view.zones.find(z => z.zone === 'Z1')!.count).toBeGreaterThan(0)
    expect(view.findings.map(f => f.title)).toEqual(['secret ci', 'auth', 'paiement'])

    // Recalcul : remplacé, pas dupliqué.
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)
    const n = await pool.query('SELECT 1 FROM finding_criticality WHERE scan_id = $1', [scanId])
    expect(n.rowCount).toBe(4)
  })

  it('n’applique pas un .scanoria.yml lu à un autre commit (G11)', async () => {
    const { scanId } = await scanWith({ paths: 'src/pay/charge.py\n' })
    await configAt(randomBytes(20).toString('hex'))
    const pay = await finding(scanId, { path: 'src/pay/charge.py', title: 'paiement ancien' })
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)
    const r = await pool.query<{ score: number }>('SELECT score FROM finding_criticality WHERE finding_id = $1', [pay])
    expect(r.rows[0]!.score).toBe(0)
  })

  it('signale une liste de fichiers tronquée et une exception échue reste dans la vue', async () => {
    const lines = Array.from({ length: 50_000 }, (_, i) => `src/auth/f${i}.py`).join('\n') + '\n'
    const { scanId } = await scanWith({ paths: lines })
    const f = await finding(scanId, { path: 'src/auth/f1.py', title: 'exception échue' })
    await pool.query(`UPDATE findings SET status = 'accepted', status_until = current_date - 1, status_reason = 'r' WHERE id = $1`, [f])
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)
    const view = await criticalView(pool, project)
    expect(view.run?.coverage.tree_truncated).toBe(true)
    expect(view.run?.truncated).toBe(true)
    expect(view.findings.map(x => x.title)).toContain('exception échue')
  })

  it('ignore une analyse d’image ou sans résultat, et ne lève jamais', async () => {
    const img = await scanWith({ paths: 'a\n', source: 'image' })
    expect(await recordCriticality(pool, { scanId: img.scanId, projectId: project, scansDir })).toBe(false)
    const lost = await scanWith({ paths: 'a\n' })
    rmSync(join(scansDir, 'results', lost.jobId, 'result.json'))
    expect(await recordCriticality(pool, { scanId: lost.scanId, projectId: project, scansDir })).toBe(false)
    expect(await recordCriticality(pool, { scanId: randomUUID(), projectId: project, scansDir })).toBe(false)
    expect(await recordCriticality(pool, { scanId: 'pas-un-uuid', projectId: project, scansDir })).toBe(false)
  })

  it('P2 : enregistre les chemins d’attaque d’une route vers un résultat SAST', async () => {
    const reachDoc = {
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'reach-index', version: '1.1.0' } },
        properties: { 'scanoria/reach-index': { version: 1, languages: ['python'], files: 3, truncated: false, errors: 0, skipped: 0 } },
        results: [edge('api/app.py', 'api/handlers.py'), edge('api/handlers.py', 'api/store.py')] }],
    }
    const { scanId } = await scanWith({ paths: 'api/app.py\napi/handlers.py\napi/store.py\n', surface: true, reach: reachDoc })
    const sink = await finding(scanId, { path: 'api/store.py', severity: 'high', title: 'injection' })
    const far = await finding(scanId, { path: 'lib/other.py', title: 'ailleurs' })
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)

    const out = await findingAttackPaths(pool, sink)
    expect(out?.scan_id).toBe(scanId)
    expect(out?.coverage).toEqual({ graph: true, entries: expect.any(Number), truncated: false })
    expect(out?.paths).toHaveLength(1)
    expect(out!.paths[0]).toMatchObject({ rank: 0, kind: 'sink', chain: ['api/app.py', 'api/handlers.py', 'api/store.py'], target: 'api/store.py' })
    // Le banc d'essai surface-index a /health sans garde et /admin gardée : la route sans garde passe d'abord.
    expect(out!.paths[0]!.entry).toMatchObject({ file: 'api/app.py', auth: 'not-seen' })
    expect((await findingAttackPaths(pool, far))?.paths).toEqual([])

    // Recalcul : remplacé ; suppression du calcul : chemins supprimés avec lui.
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)
    expect((await pool.query('SELECT 1 FROM critical_paths WHERE scan_id = $1', [scanId])).rowCount).toBe(1)
    await pool.query('DELETE FROM critical_runs WHERE scan_id = $1', [scanId])
    expect(await findingAttackPaths(pool, sink)).toEqual({ scan_id: null, coverage: null, paths: [], chains: [] })
    expect(await findingAttackPaths(pool, randomUUID())).toBeNull()
  })

  it('P3 : chaînes toxiques enregistrées, montrées et lues par le gate', async () => {
    const reachDoc = {
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'reach-index', version: '1.1.0' } },
        properties: { 'scanoria/reach-index': { version: 1, languages: ['python'], files: 3, truncated: false, errors: 0, skipped: 0 } },
        results: [edge('api/app.py', 'api/store.py')] }],
    }
    const { scanId } = await scanWith({ paths: 'api/app.py\napi/store.py\n.github/workflows/deploy.yml\n', surface: true, reach: reachDoc })
    const sqli = await finding(scanId, { path: 'api/store.py', severity: 'medium', title: 'sqli', cwe: ['CWE-89'] })
    const secret = await finding(scanId, { path: '.github/workflows/deploy.yml', severity: 'high', category: 'secrets', tool: 'gitleaks', secret_type: 'aws-access-key', title: 'secret' })
    const plain = await finding(scanId, { path: 'api/store.py', severity: 'medium', title: 'autre', cwe: ['CWE-79'] })
    expect(await recordCriticality(pool, { scanId, projectId: project, scansDir })).toBe(true)

    const rows = await pool.query<{ finding_id: string, chain: string }>('SELECT finding_id::text, chain FROM critical_chains WHERE scan_id = $1 ORDER BY chain', [scanId])
    expect(rows.rows).toEqual([{ finding_id: sqli, chain: 'C3' }, { finding_id: secret, chain: 'C4' }])
    const paths = await findingAttackPaths(pool, sqli)
    expect(paths?.chains).toEqual([{ chain: 'C3', evidence: expect.objectContaining({ cwe: ['CWE-89'], file: 'api/app.py' }) }])
    const view = await criticalView(pool, project)
    expect(view.chains).toEqual([{ chain: 'C3', count: 1 }, { chain: 'C4', count: 1 }])
    expect(view.findings.find(f => f.id === sqli)?.chains).toEqual(['C3'])

    const { loadGateInput, computeVerdict } = await import('../../server/gates/evaluate')
    const loaded = await loadGateInput(pool, scanId)
    const byId = new Map(loaded.input.findings.map(f => [f.id, f]))
    expect(byId.get(sqli)).toMatchObject({ chains: ['C3'] })
    expect(byId.get(secret)).toMatchObject({ chains: ['C4'], criticality: 3 })
    expect(byId.get(plain)).toMatchObject({ chains: [] })
    // Analyse sans plan (d'avant la 1.2.2) : couverture non exigée au rejeu.
    expect(loaded.input.critical).toMatchObject({ applicable: false, computed: true, complete: true, sastRan: false })
    // Règles inactives (gate par défaut) : la chaîne ne bloque pas ; activée : elle bloque.
    expect(computeVerdict(loaded.input).reasons.some(r => r.code === 'critical-chain')).toBe(false)
    const strict = computeVerdict({ ...loaded.input, rules: { ...loaded.input.rules, critical_chains_block: true } })
    expect(strict.reasons.find(r => r.code === 'critical-chain')).toMatchObject({ blocking: true, count: 2 })
  })

  it('vue vide tant qu’aucun calcul n’existe', async () => {
    const other = (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('beta', 'beta', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0]!.id
    expect(await criticalView(pool, other)).toEqual({ run: null, zones: [], chains: [], findings: [] })
  })
})
