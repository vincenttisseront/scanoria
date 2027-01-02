// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.24 : les résultats de Dependency-Track (SARIF de dtrack-upload) entrent
// dans les résultats de l'analyse contre un vrai PostgreSQL 16. Une vulnérabilité
// vue aussi par Grype partage sa clé de recoupement F16 et ne compte qu'une fois
// dans le quality gate ; une violation de politique DT devient un résultat.

import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { evaluateGate } from '../../server/gates/evaluate'
import { hashPassword } from '../../server/utils/password'
import { createTriageRule } from '../../server/findings/triage-rules'

const RECORDED = join(__dirname, '../../../modules/dtrack-upload/tests/recorded.sarif')

describe.skipIf(!DATABASE_URL)('résultats de Dependency-Track dans les analyses (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let scanId: string

  async function ingest(moduleId: string, doc: unknown) {
    const resultDir = join(root, 'results', scanId)
    await mkdir(join(resultDir, moduleId), { recursive: true })
    await writeFile(join(resultDir, moduleId, 'r.sarif'), JSON.stringify(doc))
    return ingestModuleOutputs(db.pool, { scanId, moduleId, resultDir, outputs: { sarif: `${moduleId}/r.sarif` } })
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-dtrack-findings-'))
    const index = { schema: 1, version: 1, modules: [
      { id: 'grype', version: '1.0.0', categories: ['sca'] },
      { id: 'dtrack-upload', version: '1.1.0', categories: ['sbom', 'sca'] },
    ] }
    await writeFile(join(root, 'catalog-index.json'), JSON.stringify(index))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_CATALOG_INDEX_FILE: join(root, 'catalog-index.json') }))
    const projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('dt', 'Dependency-Track', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`,
    )).rows[0]!.id
    scanId = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at)
       VALUES ($1, 1, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'ingesting', gen_random_uuid(), now())
       RETURNING id`, [projectId],
    )).rows[0]!.id
    await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'grype', '1.0.0', 'ok'), ($1, 'dtrack-upload', '1.1.0', 'ok')`, [scanId])
  })

  afterAll(async () => {
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('SARIF de dtrack-upload ingéré, recoupé avec Grype, compté une fois par le gate', async () => {
    const grype = { version: '2.1.0', runs: [{ tool: { driver: { name: 'grype', rules: [] } }, results: [{
      ruleId: 'CVE-2021-44906', level: 'error', message: { text: 'minimist 1.2.5 CVE-2021-44906' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'package-lock.json' } } }],
      properties: { purl: 'pkg:npm/minimist@1.2.5', severity: 'critical' },
    }] }] }
    await ingest('grype', grype)
    await ingest('dtrack-upload', JSON.parse(await readFile(RECORDED, 'utf8')))
    await finalizeScanFindings(db.pool, scanId, { complete: true })

    const rows = (await db.pool.query<{ tool: string, rule_id: string, severity: string, correlation_key: string | null }>(
      'SELECT tool, rule_id, severity, correlation_key FROM findings ORDER BY tool, rule_id',
    )).rows
    const dtVuln = rows.find(r => r.rule_id === 'GHSA-xvch-5gv4-984h')!
    const grypeVuln = rows.find(r => r.rule_id === 'CVE-2021-44906')!
    expect(dtVuln.severity).toBe('critical')
    expect(dtVuln.correlation_key).toMatch(/^[0-9a-f]{64}$/)
    expect(dtVuln.correlation_key).toBe(grypeVuln.correlation_key)
    const policy = rows.find(r => r.rule_id === 'dtrack-policy-licences-revoir')!
    expect(policy.severity).toBe('medium')
    expect(policy.correlation_key).not.toBe(dtVuln.correlation_key)

    const v = await evaluateGate(db.pool, scanId)
    const total = Object.values(v.counts).reduce((a, b) => a + b, 0)
    expect(total).toBe(2)
    expect(v.counts.critical).toBe(1)
  })

  it('1.6.20 : une règle par chemin ferme un résultat que Dependency-Track rend sans fichier', async () => {
    const projectId = (await db.pool.query<{ project_id: string }>('SELECT project_id FROM scans WHERE id = $1', [scanId])).rows[0]!.project_id
    const user = (await db.pool.query<{ id: number }>(`INSERT INTO users (username, role, password_hash) VALUES ('regles', 'admin', $1) RETURNING id::int AS id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id
    await db.pool.query(
      `INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version, paths)
       VALUES ($1, $2, 'pkg:npm/minimist@1.2.5', 'npm', 'minimist', '1.2.5', '{modules/a/testbed/package-lock.json}')`, [scanId, projectId])
    await createTriageRule(db.pool, { project_id: projectId, match: { path: 'modules/*/testbed/**' }, action: 'false-positive', reason: 'banc d\'essai', expires_on: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10) },
      { id: user, username: 'regles', role: 'admin' })
    const row = async () => (await db.pool.query<{ path: string | null, status: string }>(`SELECT path, status FROM findings WHERE rule_id = 'GHSA-xvch-5gv4-984h'`)).rows[0]
    expect((await row())!.status).toBe('new')
    await ingest('dtrack-upload', JSON.parse(await readFile(RECORDED, 'utf8')))
    expect(await row()).toEqual({ path: 'modules/a/testbed/package-lock.json', status: 'false-positive' })
  })

  it('1.6.23 : une règle par chemin ferme un résultat que Trivy rend pendant une re-corrélation', async () => {
    const source = scanId
    const projectId = (await db.pool.query<{ project_id: string }>('SELECT project_id FROM scans WHERE id = $1', [source])).rows[0]!.project_id
    const recorrelation = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, job_id, started_at, sbom_source)
       SELECT project_id, 2, 'recorrelate', priority, 'sbom:main', profile_id, gate_id, 'ingesting', gen_random_uuid(), now(), id FROM scans WHERE id = $1
       RETURNING id`, [source])).rows[0]!.id
    await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'trivy', '0.76.2', 'ok')`, [recorrelation])
    // Sortie réelle de « trivy sbom » 0.76.2 : le chemin est un type de paquets (ou vide), jamais un fichier.
    const result = (name: string, version: string, cve: string, uri: string) => ({
      ruleId: cve, level: 'error',
      message: { text: `Package: ${name}\nInstalled Version: ${version}\nVulnerability ${cve}\nSeverity: CRITICAL\nFixed Version: 9.9.9\nLink: [${cve}](https://avd.aquasec.com/nvd/${cve.toLowerCase()})` },
      locations: [{ physicalLocation: { artifactLocation: { uri, uriBaseId: 'ROOTPATH' }, region: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 } } }],
    })
    await db.pool.query(
      `INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version, paths)
       VALUES ($1, $2, 'pkg:npm/livre@1.0.0', 'npm', 'livre', '1.0.0', '{modules/a/testbed/package-lock.json,webui/package-lock.json}')`, [source, projectId])
    scanId = recorrelation
    try {
      await ingest('trivy', { version: '2.1.0', runs: [{ tool: { driver: { name: 'Trivy', rules: [] } }, results: [
        result('minimist', '1.2.5', 'CVE-2021-44906', 'Node.js'),
        result('livre', '1.0.0', 'CVE-2026-0002', 'Node.js'),
        result('inconnu', '1.0.0', 'CVE-2026-0003', ''),
        result('sans-fichier', '1.0.0', 'CVE-2026-0004', 'Node.js'),
      ] }] })
    }
    finally {
      scanId = source
    }
    const rows = (await db.pool.query<{ rule_id: string, path: string | null, status: string }>(`SELECT rule_id, NULLIF(path, '') AS path, status FROM findings WHERE tool = 'trivy' ORDER BY rule_id`)).rows
    expect(rows).toEqual([
      { rule_id: 'CVE-2021-44906', path: 'modules/a/testbed/package-lock.json', status: 'false-positive' },
      // Aussi livrée ailleurs : la règle du banc d'essai ne la ferme jamais.
      { rule_id: 'CVE-2026-0002', path: 'webui/package-lock.json', status: 'new' },
      { rule_id: 'CVE-2026-0003', path: null, status: 'new' },
      { rule_id: 'CVE-2026-0004', path: null, status: 'new' },
    ])
  })
})
