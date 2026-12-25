// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.6 (Q2) : couverture réelle par langage, de la mesure d'Opengrep à la page.

import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { codeCoverage } from '../../server/findings/code-coverage'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const MEASURED = {
  languages: {
    python: { rules: 4, cwes: { 'CWE-89': 3, 'CWE-798': 1 }, witness: { dir: 'app', found: { 'CWE-89': true } } },
    java: { rules: 2, cwes: { 'CWE-89': 2 }, witness: { dir: 'lib', found: { 'CWE-89': false } } },
  },
  unread_rules: 1,
  witness: 'done',
}
const INDEX = {
  schema_version: 1,
  modules: [
    { id: 'surface-index', version: '1', categories: ['sast'], scan: { network: 'none', applies_to: { detect: ['go'] } } },
    { id: 'kics', version: '1', categories: ['iac'], scan: { network: 'none' } },
  ],
}

describe.skipIf(!DATABASE_URL)('couverture du code (PostgreSQL)', () => {
  let db: TestDatabase
  let root: string
  let projectId: string
  let number = 0

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-couverture-'))
    await writeFile(join(root, 'index.json'), JSON.stringify(INDEX))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_CATALOG_INDEX_FILE: join(root, 'index.json') }))
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, default_branch, profile_id, gate_id, detection)
       VALUES ('app', 'Application', 'archive', 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $1) RETURNING id`,
      [JSON.stringify({ languages: ['python', 'java', 'go', 'hcl', 'rust'], language_files: { python: 8, java: 3, go: 2, hcl: 1, rust: 5 } })])).rows[0]!.id
  })
  afterAll(async () => {
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  async function scan(modules: string[], measured: unknown, ref = 'main') {
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, finished_at)
       VALUES ($1, $2, 'manual', 50, $3, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', gen_random_uuid(), now(), now())
       RETURNING id`, [projectId, ++number, ref])).rows[0]!.id
    for (const m of modules) await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1', 'ok')`, [id, m])
    const dir = join(root, id)
    await mkdir(dir, { recursive: true })
    await writeFile(join(dir, 'r.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'opengrep' } }, properties: { scanoria: { code_coverage: measured } }, results: [] }] }))
    const out = await ingestModuleOutputs(db.pool, { scanId: id, moduleId: 'opengrep', resultDir: dir, outputs: { sarif: 'r.sarif' }, categories: ['sast'] })
    expect(out.errors).toEqual([])
    await finalizeScanFindings(db.pool, id, { complete: true })
    return (await db.pool.query<{ coverage: { gaps: Record<string, unknown>[], code?: unknown } }>('SELECT coverage FROM scans WHERE id = $1', [id])).rows[0]!.coverage
  }

  it('sans analyse : rien n’est affirmé', async () => {
    expect(await codeCoverage(db.pool, null)).toEqual([{ project_id: projectId, project_name: 'Application', scan: null, languages: [], unread_rules: 0, witness_failed: false }])
  })

  it('un langage n’est couvert que si un outil a des règles ; un témoin manqué est signalé', async () => {
    const coverage = await scan(['opengrep', 'surface-index', 'kics'], MEASURED)
    expect(coverage.gaps).toEqual([
      { kind: 'witness-missed', module: 'opengrep', language: 'java', path: 'lib', cwes: ['CWE-89'], count: 1, total: 1 },
      { kind: 'language-without-module', language: 'go', files: 2, modules: ['opengrep', 'sonar-scanner'] },
      { kind: 'language-without-module', language: 'rust', files: 5, modules: [] },
    ])
    const [project] = await codeCoverage(db.pool, projectId)
    expect(project!.unread_rules).toBe(1)
    expect(project!.languages.map(l => [l.language, l.covered, l.tools])).toEqual([
      ['rust', false, []], ['go', false, []],
      ['python', true, [{ id: 'opengrep', rules: 4 }]], ['java', true, [{ id: 'opengrep', rules: 2 }]], ['hcl', true, [{ id: 'kics', rules: null }]],
    ])
    const by = Object.fromEntries(project!.languages.map(l => [l.language, l]))
    expect(by.python!.flaws.sql).toEqual({ rules: 3, witness: 'found' })
    expect(by.python!.flaws.xss).toEqual({ rules: 0, witness: null })
    expect(by.java!.flaws.sql).toEqual({ rules: 2, witness: 'missed' })
    expect(by.java!.witness).toEqual({ module: 'opengrep', dir: 'lib', found: 0, total: 1 })
    expect(by.hcl!.flaws.sql).toEqual({ rules: null, witness: null })
  })

  it('sans mesure : langages déclarés ; une autre branche ne change pas la page', async () => {
    const coverage = await scan(['opengrep', 'bandit'], { languages: 'x' }, 'essai')
    expect(coverage.code).toBeUndefined()
    expect(coverage.gaps.map(g => g.language)).toEqual(['hcl', 'rust'])
    expect((await codeCoverage(db.pool, projectId))[0]!.scan!.number).toBe(1)
    await scan(['opengrep', 'bandit'], undefined)
    await db.pool.query(`UPDATE scan_modules SET status = 'error' WHERE module_id = 'bandit'`)
    const failed = (await codeCoverage(db.pool, projectId))[0]!.languages.find(l => l.language === 'python')!
    expect([failed.tools.map(x => x.id), failed.failed]).toEqual([['opengrep'], ['bandit']])
    await db.pool.query(`UPDATE scan_modules SET status = 'ok' WHERE module_id = 'bandit'`)
    const python = (await codeCoverage(db.pool, projectId))[0]!.languages.find(l => l.language === 'python')!
    expect(python.tools).toEqual([{ id: 'bandit', rules: null }, { id: 'opengrep', rules: null }])
  })
})
