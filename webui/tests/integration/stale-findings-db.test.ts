// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.32 contre un vrai PostgreSQL 16 : un résultat de dépendance créé par une
// re-corrélation (F3) sur le SBOM d'un état ancien est fermé dès qu'une analyse
// plus récente du dépôt n'a plus la version signalée, pour n'importe quel
// paquet ; et la re-corrélation ne rejoue jamais un SBOM dépassé.

import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { finalizeScanFindings, ingestModuleOutputs } from '../../server/findings/ingest'
import { closeStaleFindings } from '../../server/findings/stale-findings'
import { latestSbomScans } from '../../server/scans/recorrelate'

const MODULES = fileURLToPath(new URL('../../../modules/', import.meta.url))

describe.skipIf(!DATABASE_URL)('résultats périmés (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let projectId: string
  let scanNo = 0
  let sarif: Record<string, unknown>
  const jobs = new Map<string, string>()

  async function newScan(opts: { trigger?: string, ref?: string, source?: string, modules?: string[], sbom?: [string, string][] } = {}): Promise<string> {
    scanNo++
    const jobId = crypto.randomUUID()
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, job_id, started_at, sbom_source, queued_at)
       VALUES ($1, $2, $3, 50, $4, $5, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'),
               'ingesting', $6, now(), $7, clock_timestamp())
       RETURNING id`,
      [projectId, scanNo, opts.trigger ?? 'manual', opts.ref ?? 'main', randomBytes(20).toString('hex'), jobId, opts.source ?? null],
    )
    const id = r.rows[0]!.id
    jobs.set(id, jobId)
    for (const m of opts.modules ?? ['osv-scanner']) {
      await db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, $2, '1.0.0', 'ok')`, [id, m])
    }
    for (const [name, version] of opts.sbom ?? []) {
      await db.pool.query(
        `INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version) VALUES ($1, $2, $3, 'npm', $4, $5)`,
        [id, projectId, `pkg:npm/${name}@${version}`, name, version])
    }
    return id
  }

  async function done(scanId: string) {
    await db.pool.query(`UPDATE scans SET status = 'done', finished_at = clock_timestamp() WHERE id = $1`, [scanId])
  }

  async function ingestOsv(scanId: string) {
    const resultDir = join(root, 'scans', 'results', jobs.get(scanId)!)
    await mkdir(join(resultDir, 'osv-scanner'), { recursive: true })
    await writeFile(join(resultDir, 'osv-scanner', 'result.sarif'), JSON.stringify(sarif))
    return ingestModuleOutputs(db.pool, { scanId, moduleId: 'osv-scanner', resultDir, outputs: { sarif: 'osv-scanner/result.sarif' } })
  }

  const status = async () => (await db.pool.query<{ status: string }>(
    `SELECT status FROM findings WHERE project_id = $1 AND package ->> 'name' = 'minimist'`, [projectId])).rows.map(r => r.status)

  /** Analyse du dépôt sur l'état ancien (minimist@1.2.5), avant la publication de l'avis : rien trouvé. */
  async function oldStateThenRecorrelation(): Promise<{ source: string, rc: string }> {
    const source = await newScan({ sbom: [['minimist', '1.2.5'], ['ws', '8.23.1']] })
    await finalizeScanFindings(db.pool, source, { complete: true })
    await done(source)
    // La base reçoit l'avis : la re-corrélation rejoue le SBOM ancien et crée le résultat.
    const rc = await newScan({ trigger: 'recorrelate', ref: 'sbom:main', source })
    await ingestOsv(rc)
    await finalizeScanFindings(db.pool, rc, { complete: false })
    await done(rc)
    expect(await status()).toEqual(['new'])
    return { source, rc }
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-stale-'))
    process.env.SCANORIA_SCANS_DIR = join(root, 'scans')
    await writeFile(join(root, 'catalog-index.json'), JSON.stringify({ schema: 1, version: 1, modules: [{ id: 'osv-scanner', version: '1.0.0', categories: ['sca'] }] }))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_CATALOG_INDEX_FILE: join(root, 'catalog-index.json') }))
    sarif = JSON.parse(await readFile(`${MODULES}osv-scanner/tests/recorded.sarif`, 'utf8')) as Record<string, unknown>
  })

  beforeEach(async () => {
    const p = await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, profile_id, gate_id, default_branch)
       VALUES ($1, 'Démo', 'git', 'https://forge.exemple.test/demo.git', (SELECT id FROM profiles WHERE slug = 'rapide'),
               (SELECT id FROM gates WHERE slug = 'defaut'), 'main') RETURNING id`,
      [`demo-${randomBytes(4).toString('hex')}`],
    )
    projectId = p.rows[0]!.id
  })

  afterAll(async () => {
    delete process.env.SCANORIA_SCANS_DIR
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('verrou corrigé : la version signalée a disparu du SBOM récent, le résultat est fermé', async () => {
    await oldStateThenRecorrelation()
    const fresh = await newScan({ sbom: [['minimist', '1.2.8'], ['ws', '8.23.1']] })
    const out = await finalizeScanFindings(db.pool, fresh, { complete: true })
    await done(fresh)
    expect(out.fixedCount).toBe(1)
    expect(await status()).toEqual(['fixed'])
  })

  it('version toujours présente dans le SBOM récent : le résultat reste ouvert', async () => {
    const { rc } = await oldStateThenRecorrelation()
    // Analyse récente, mais commencée avant la fin de la re-corrélation (base plus ancienne) : l'outil ne l'a pas vu.
    const fresh = await newScan({ sbom: [['minimist', '1.2.5']] })
    await db.pool.query(`UPDATE scans SET queued_at = (SELECT finished_at - interval '1 second' FROM scans WHERE id = $2) WHERE id = $1`, [fresh, rc])
    await finalizeScanFindings(db.pool, fresh, { complete: true })
    await done(fresh)
    expect(await status()).toEqual(['new'])
  })

  it('analyse récente sans SBOM : fermé si l’outil y a tourné après la re-corrélation sans le signaler', async () => {
    await oldStateThenRecorrelation()
    const failed = await newScan({ modules: [] })
    await finalizeScanFindings(db.pool, failed, { complete: true })
    await done(failed)
    expect(await status()).toEqual(['new'])
    const fresh = await newScan()
    await finalizeScanFindings(db.pool, fresh, { complete: true })
    await done(fresh)
    expect(await status()).toEqual(['fixed'])
  })

  it('une branche ne ferme pas la re-corrélation de la branche par défaut ; un tri humain est respecté', async () => {
    await oldStateThenRecorrelation()
    const branch = await newScan({ ref: 'feature/x', sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, branch, { complete: true })
    await done(branch)
    expect(await status()).toEqual(['new'])
    await db.pool.query(`UPDATE findings SET status = 'false-positive' WHERE project_id = $1`, [projectId])
    const fresh = await newScan({ sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, fresh, { complete: true })
    await done(fresh)
    expect(await status()).toEqual(['false-positive'])
  })

  it('une analyse incrémentale de PR (SBOM partiel) ne ferme rien', async () => {
    await oldStateThenRecorrelation()
    const pr = await newScan({ sbom: [['ws', '8.23.1']] })
    await db.pool.query(`UPDATE scans SET incremental = true, pull_request = '{"number": 3, "base_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' WHERE id = $1`, [pr])
    await finalizeScanFindings(db.pool, pr, { complete: false })
    await done(pr)
    expect(await status()).toEqual(['new'])
  })

  it('un rejeu (G11) ou une sortie tronquée ne ferme rien', async () => {
    await oldStateThenRecorrelation()
    const replay = await newScan({ trigger: 'replay', sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, replay, { complete: true })
    await done(replay)
    expect(await status()).toEqual(['new'])
    const truncated = await newScan({ sbom: [['minimist', '1.2.8']] })
    await db.pool.query(`UPDATE scans SET coverage = '{"gaps": [{"kind": "output-truncated", "module": "syft"}]}' WHERE id = $1`, [truncated])
    await finalizeScanFindings(db.pool, truncated, { complete: true })
    await done(truncated)
    expect(await status()).toEqual(['new'])
  })

  it('pendant l’analyse (verdict anticipé, V8) : rien n’est fermé', async () => {
    await oldStateThenRecorrelation()
    const running = await newScan({ sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, running, { complete: false })
    expect(await status()).toEqual(['new'])
    await finalizeScanFindings(db.pool, running, { complete: true })
    expect(await status()).toEqual(['fixed'])
  })

  it('vu en dernier par une analyse de release (étiquette) : fermé par la branche par défaut', async () => {
    const tag = await newScan({ trigger: 'release', ref: 'v1.2.0', sbom: [['minimist', '1.2.5']] })
    await ingestOsv(tag)
    await finalizeScanFindings(db.pool, tag, { complete: true })
    await done(tag)
    expect(await status()).toEqual(['new'])
    const main = await newScan({ sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, main, { complete: true })
    await done(main)
    expect(await status()).toEqual(['fixed'])
  })

  it('analyse intermédiaire sans l’outil : la suivante où il tourne ferme le résultat', async () => {
    const a = await newScan()
    await ingestOsv(a)
    await finalizeScanFindings(db.pool, a, { complete: true })
    await done(a)
    const b = await newScan({ modules: ['gitleaks'] })
    await finalizeScanFindings(db.pool, b, { complete: true })
    await done(b)
    expect(await status()).toEqual(['new'])
    const c = await newScan()
    await finalizeScanFindings(db.pool, c, { complete: true })
    await done(c)
    expect(await status()).toEqual(['fixed'])
  })

  it('vu en dernier sur une autre branche : jamais fermé par la branche par défaut', async () => {
    const br = await newScan({ ref: 'feature/y' })
    await ingestOsv(br)
    await finalizeScanFindings(db.pool, br, { complete: true })
    await done(br)
    const main = await newScan({ sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, main, { complete: true })
    await done(main)
    expect(await status()).toEqual(['new'])
  })

  it('revu ensuite par une PR : toujours fermé par la branche par défaut ; une release en cours le protège', async () => {
    const a = await newScan({ sbom: [['minimist', '1.2.5']] })
    await ingestOsv(a)
    await finalizeScanFindings(db.pool, a, { complete: true })
    await done(a)
    const pr = await newScan({ ref: 'refs/pull/4/head' })
    await db.pool.query(`UPDATE scans SET pull_request = '{"number": 4, "base_sha": "${'b'.repeat(40)}"}' WHERE id = $1`, [pr])
    await ingestOsv(pr)
    await finalizeScanFindings(db.pool, pr, { complete: false })
    await done(pr)
    // Release en cours (ingestion) qui le voit : rien n'est fermé tant qu'elle n'est pas terminée.
    const rel = await newScan({ trigger: 'release', ref: 'v2.0.0' })
    await ingestOsv(rel)
    // Sans OSV ici : seule la règle des résultats périmés (par le SBOM) peut fermer.
    const main = await newScan({ modules: ['syft'], sbom: [['minimist', '1.2.8']] })
    await finalizeScanFindings(db.pool, main, { complete: true })
    await done(main)
    expect(await status()).toEqual(['new'])
    await db.pool.query(`UPDATE scans SET status = 'error', finished_at = clock_timestamp() WHERE id = $1`, [rel])
    expect(await closeStaleFindings(db.pool, projectId)).toBe(1)
    expect(await status()).toEqual(['fixed'])
  })

  it('SBOM de référence incomplet (dépendances transitives non résolues) : rien n’est fermé par le SBOM', async () => {
    const tag = await newScan({ trigger: 'release', ref: 'v1.0.0', sbom: [['minimist', '1.2.5']] })
    await ingestOsv(tag)
    await finalizeScanFindings(db.pool, tag, { complete: true })
    await done(tag)
    const main = await newScan({ modules: ['syft'], sbom: [['ws', '8.23.1']] })
    await db.pool.query(`UPDATE scans SET coverage = '{"gaps": [{"kind": "transitive-unresolved", "module": "osv-scanner", "reason": "offline"}]}' WHERE id = $1`, [main])
    await finalizeScanFindings(db.pool, main, { complete: true })
    await done(main)
    expect(await status()).toEqual(['new'])
  })

  it('reprise : les résultats laissés ouverts par une version précédente sont fermés par la passe périodique', async () => {
    await oldStateThenRecorrelation()
    const fresh = await newScan({ sbom: [['minimist', '1.2.8']] })
    await done(fresh)
    expect(await status()).toEqual(['new'])
    expect(await closeStaleFindings(db.pool, null)).toBeGreaterThanOrEqual(1)
    expect(await status()).toEqual(['fixed'])
    expect(await closeStaleFindings(db.pool, projectId)).toBe(0)
  })

  it('la re-corrélation ne rejoue jamais un SBOM dépassé par une analyse plus récente de la branche', async () => {
    const old = await newScan({ sbom: [['minimist', '1.2.5']] })
    await done(old)
    expect((await latestSbomScans(db.pool)).filter(s => s.project_id === projectId).map(s => s.scan_id)).toEqual([old])
    const replay = await newScan({ trigger: 'replay', sbom: [['minimist', '1.2.4']] })
    await done(replay)
    expect((await latestSbomScans(db.pool)).filter(s => s.project_id === projectId).map(s => s.scan_id)).toEqual([old])
    const newer = await newScan({ modules: ['gitleaks'] })
    await done(newer)
    expect((await latestSbomScans(db.pool)).filter(s => s.project_id === projectId)).toEqual([])
    // Branche par défaut d'abord, même si une branche a un SBOM plus récent.
    const main = await newScan({ sbom: [['minimist', '1.2.8']] })
    await done(main)
    const branch = await newScan({ ref: 'feature/x', sbom: [['minimist', '1.2.9']] })
    await done(branch)
    expect((await latestSbomScans(db.pool)).filter(s => s.project_id === projectId).map(s => s.scan_id)).toEqual([main])
  })
})
