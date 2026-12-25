// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.5.1 (Q1) : chemin de la donnée, de la sortie d'Opengrep à la fiche, à
// l'export SARIF, au prompt de correction et aux données lues par l'IA.

import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { getFinding } from '../../server/findings/triage'
import { collectExport, findingsSarif } from '../../server/findings/export'
import { findingPrompt } from '../../server/findings/fix-prompt'
import { FINDING_COLUMNS, findingInput } from '../../server/ai/task-kit'
import { mergedSarif } from '../../server/release/artifacts'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const at = (uri: string, startLine: number, text: string, kind: string) =>
  ({ kinds: [kind], location: { physicalLocation: { artifactLocation: { uri }, region: { startLine, snippet: { text } } } } })
const LOCATIONS = [at('app/views.py', 4, 'nom = request.args["nom"]', 'source'), at('app/views.py', 5, 'lire(nom)', 'call'), at('app/store.py', 9, 'open(nom)', 'sink')]
const FLOW = [
  { kind: 'source', path: 'app/views.py', line: 4, snippet: 'nom = request.args["nom"]' },
  { kind: 'call', path: 'app/views.py', line: 5, snippet: 'lire(nom)' },
  { kind: 'sink', path: 'app/store.py', line: 9, snippet: 'open(nom)' },
]

describe.skipIf(!DATABASE_URL)('chemin de la donnée (PostgreSQL)', () => {
  let db: TestDatabase
  let root: string
  let projectId: string

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-flow-'))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url }))
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, default_branch, profile_id, gate_id)
       VALUES ('app', 'Application', 'archive', 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
  })
  afterAll(async () => {
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  async function scan(number: number, flow: boolean, interfile: string, ref = 'main') {
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at)
       VALUES ($1, $2, 'manual', 50, $3, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(), now())
       RETURNING id`, [projectId, number, ref])).rows[0]!.id
    await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'opengrep', '2.0.0', 'ok')`, [id])
    const dir = join(root, id)
    await mkdir(join(dir, 'opengrep'), { recursive: true })
    await writeFile(join(dir, 'opengrep', 'r.sarif'), JSON.stringify({ version: '2.1.0', runs: [{
      tool: { driver: { name: 'opengrep', rules: [{ id: 'scanoria-python-taint-path', properties: { tags: ['CWE-22'] } }] } },
      properties: { scanoria: { interfile, interfile_late_rules: ['scanoria-python-taint-ssrf'] } },
      results: [{ ruleId: 'scanoria-python-taint-path', level: 'error', message: { text: 'Chemin reçu' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'app/store.py' }, region: { startLine: 9, snippet: { text: 'open(nom)' } } } }],
        ...(flow ? { codeFlows: [{ threadFlows: [{ locations: LOCATIONS }] }] } : {}) }] }] }))
    const out = await ingestModuleOutputs(db.pool, { scanId: id, moduleId: 'opengrep', resultDir: dir, outputs: { sarif: 'opengrep/r.sarif' }, categories: ['sast'] })
    expect(out.errors).toEqual([])
    await finalizeScanFindings(db.pool, id, { complete: true })
    const gaps = (await db.pool.query<{ gaps: { kind: string }[] | null }>(`SELECT coverage->'gaps' AS gaps FROM scans WHERE id = $1`, [id])).rows[0]!.gaps ?? []
    return { id, gap: gaps.filter(g => g.kind === 'interfile-partial') }
  }

  it('chemin gardé, relu partout, puis retiré quand l’outil ne le donne plus', async () => {
    const first = await scan(1, true, 'partial')
    expect(first.gap).toEqual([{ kind: 'interfile-partial', module: 'opengrep', reason: 'partial', rules: ['scanoria-python-taint-ssrf'] }])
    const { rows: [row] } = await db.pool.query<{ id: string }>(`SELECT id, ${FINDING_COLUMNS} FROM findings`)
    const id = row!.id
    expect((await getFinding(db.pool, id))!.data_flow).toEqual(FLOW)

    const sarifFlow = (doc: unknown) => (doc as { runs: { results: { codeFlows?: { threadFlows: { locations: { kinds: string[] }[] }[] }[] }[] }[] })
      .runs.flatMap(r => r.results).map(r => r.codeFlows?.[0]!.threadFlows[0]!.locations.map(l => l.kinds[0]))
    expect(sarifFlow(await findingsSarif(db.pool, await collectExport(db.pool, {}), null))).toEqual([['source', 'call', 'sink']])
    expect(sarifFlow((await mergedSarif(db.pool, first.id)).doc)).toEqual([['source', 'call', 'sink']])

    const prompt = await findingPrompt(db.pool, id, 'fr')
    if (!prompt || prompt === 'opt-out') throw new Error('prompt attendu')
    expect(prompt.text).toContain('chemin de la donnée')
    expect(prompt.text).toContain('- app/views.py:5: lire(nom)')
    expect(findingInput(row!).data_flow).toEqual(FLOW.map(s => ({ kind: s.kind, at: `${s.path}:${s.line}`, code: s.snippet })))
    expect(findingInput({ ...row!, secret_type: 'x' }).data_flow).toBeUndefined()

    // Une autre branche n'efface pas un chemin connu ; la branche par défaut, si.
    await scan(3, false, 'complete', 'essai')
    expect((await getFinding(db.pool, id))!.data_flow).toEqual(FLOW)
    expect((await scan(2, false, 'complete')).gap).toEqual([])
    const after = (await getFinding(db.pool, id))!
    expect(after.data_flow).toBeNull()
    expect('data_flow' in findingInput({ ...row!, data_flow: null })).toBe(false)
  })
})
