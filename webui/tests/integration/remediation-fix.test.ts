// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 et H8 (0.9, chantier C) contre un vrai PostgreSQL 16, un faux runner et
// une fausse forge :
// - fix-verify : correctif construit par la console, vérifié par le module
//   rejoué (tâche « verify » : un seul module, sans cache, diff joint), sans
//   aucun effet de bord (ni résultat, ni verdict, ni statut, ni liste) ;
// - fix-reject : résultat encore présent ou nouveau résultat = rejeté ;
// - fix-schema : sortie hors schéma ou fichier changé = rien de montré ;
// - fix-one-active : une seule remédiation IA active par résultat ;
// - fix-pr : PR brouillon étiquetée « proposé par IA » seulement si vérifié,
//   diff exact, aucune fonction de fusion ;
// - remediation-renovate : une remédiation par dépendance, jamais fusionnée.

import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadWorkerConfig, type WorkerConfig } from '../../server/scans/config'
import { enqueueScan } from '../../server/scans/enqueue'
import { defaultIntegrations, type Integrations } from '../../server/scans/integrations'
import { ScanWorker } from '../../server/scans/worker'
import { listScans } from '../../server/scans/api'
import type { ScanJob } from '../../server/scans/contract'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { excerptSha256 } from '../../server/ai/tasks/propose-fix'
import { materializeFix, type FixDeps } from '../../server/remediation/fix'
import { openRemediationPr, OpenPrError } from '../../server/remediation/pr'
import { recordRenovateModule } from '../../server/remediation/renovate'
import { remediationWriter, type DraftPullRequest, type RemediationWriter } from '../../server/forges/remediation'
import type { FileChange } from '../../server/forges/deploy'

const DIGEST = `sha256:${'a'.repeat(64)}`
const COMMIT = 'c'.repeat(40)
const HEAD = 'd'.repeat(40)
const FILE = ['import subprocess', '', '', 'def archive(name):', '    subprocess.call("tar czf out.tgz " + name, shell=True)', '    return "out.tgz"', ''].join('\n')
const LINES = FILE.split('\n').slice(0, -1)

const bandit = (rule: string, path: string, line: number, snippet: string) => ({
  ruleId: rule, level: 'error', message: { text: `bandit ${rule}` },
  locations: [{ physicalLocation: { artifactLocation: { uri: path }, region: { startLine: line, snippet: { text: snippet } } } }],
})
const TARGET = bandit('B602', 'app/run.py', 5, LINES[4]!)

describe.skipIf(!DATABASE_URL)('remédiation : correctif IA vérifié, PR brouillon, Renovate (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let cfg: WorkerConfig
  let paths: { modulesStateFile: string, catalogIndexFile: string, vigilanceStateFile: string }
  let project: string
  let originScan: string
  let findingId: string
  const opened: DraftPullRequest[] = []
  const commits: { branch: string, base: string, files: FileChange[] }[] = []
  let headContent = FILE

  const integrations: Integrations = { ...defaultIntegrations, enqueueAiTask: async () => null, runProjectSchedules: async () => {} }
  const worker = () => new ScanWorker(db.pool, cfg, paths, integrations, () => {})
  const fakeWriter: RemediationWriter = {
    kind: 'forgejo',
    readFile: async (_r, ref) => ({ content: ref === COMMIT ? FILE : headContent, sha: 'blob-1' }),
    branchHead: async () => HEAD,
    commitFiles: async (_r, base, branch, _m, files) => {
      commits.push({ base, branch, files })
      return HEAD
    },
    openDraftPullRequest: async (_r, pr) => {
      opened.push(pr)
      return { number: 41 + opened.length, url: `https://forge.exemple.test/exemple/app/pulls/${41 + opened.length}` }
    },
    pullRequestState: async () => 'open',
  }
  const fixDeps: FixDeps = { writer: async () => ({ writer: fakeWriter, repo: 'exemple/app' }) }
  const prDeps = { writer: async () => ({ writer: fakeWriter, repo: 'exemple/app', baseBranch: 'main' }), consoleUrl: 'https://analyse.exemple.test' }

  const pending = async () => (await readdir(join(cfg.scansDir, 'jobs', 'incoming'))).sort()
  async function runJob(file: string, results: unknown[], opts: { moduleStatus?: string } = {}): Promise<ScanJob> {
    const path = join(cfg.scansDir, 'jobs', 'incoming', file)
    const job = JSON.parse(await readFile(path, 'utf8')) as ScanJob
    await rm(path)
    const dir = join(cfg.scansDir, 'results', job.id)
    for (const m of job.modules) {
      await mkdir(join(dir, m.id), { recursive: true })
      await writeFile(join(dir, m.id, 'result.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: m.id, rules: [] } }, results }] }))
    }
    await writeFile(join(dir, 'result.json'), JSON.stringify({
      schema: 1, id: job.id, scan_id: job.scan_id, status: 'ok', error: null,
      started_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:01:00Z',
      source: { kind: job.source.kind, commit: COMMIT, history: 'shallow', files: 3, bytes: 300, skipped: [] },
      modules: job.modules.map(m => ({
        id: m.id, version: m.version, status: opts.moduleStatus ?? 'ok', error: null, image_digest: DIGEST, feeds: [],
        started_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:00:05Z', exit_code: 1,
        outputs: { sarif: `${m.id}/result.sarif` }, log: null, stats: { duration_ms: 4000, peak_memory_mb: 50, cpu_ms: 1000 },
      })),
    }))
    return job
  }
  const counts = async () => (await db.pool.query<{ findings: number, sf: number }>(
    `SELECT (SELECT count(*)::int FROM findings) AS findings, (SELECT count(*)::int FROM scan_findings) AS sf`)).rows[0]!

  async function proposeTask(edits: { start_line: number, end_line: number, replacement: string }[], output?: unknown): Promise<string> {
    const lines = LINES.slice(0, 6)
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, status, context, output, model, model_digest, finished_at)
       VALUES ('propose-fix', $1, 'finding', $2, 'done', $3, $4, 'modele-test:7b', 'sha256:feed', now()) RETURNING id::text`,
      [project, findingId, JSON.stringify({ path: 'app/run.py', first_line: 1, lines, excerpt_sha256: excerptSha256(lines), language: 'python', scan_id: originScan }),
        JSON.stringify(output ?? { summary: 'Appel sans shell.', confidence: 'high', edits })])
    return r.rows[0]!.id
  }
  const SAFE = [{ start_line: 5, end_line: 5, replacement: '    subprocess.call(["tar", "czf", "out.tgz", name])' }]

  async function verifyRound(results: unknown[]): Promise<{ job: ScanJob, state: string, verification: Record<string, unknown> }> {
    expect(await worker().dispatch()).toBe(1)
    const [file] = await pending()
    const job = await runJob(file!, results)
    await worker().collect()
    const r = (await db.pool.query(`SELECT state, verification FROM remediations WHERE verify_scan_id = $1`, [job.scan_id])).rows[0]
    return { job, state: r.state, verification: r.verification }
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-remediation-'))
    for (const d of ['scans/jobs/tmp', 'scans/jobs/incoming', 'scans/results', 'logs', 'requests/incoming', 'requests/tmp']) await mkdir(join(root, d), { recursive: true })
    cfg = { ...loadWorkerConfig({}), scansDir: join(root, 'scans'), runnerStateFile: join(root, 'runner.json'), scanLogsDir: join(root, 'logs'),
      heartbeatFile: join(root, 'worker.json'), retryBaseS: 0, resultMarginS: 60 }
    await writeFile(cfg.runnerStateFile, JSON.stringify({ slots: 4, busy: 0, updated_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z') }))
    paths = { modulesStateFile: join(root, 'modules-state.json'), catalogIndexFile: join(root, 'catalog-index.json'), vigilanceStateFile: join(root, 'vigilance.json') }
    const entry = (id: string, categories: string[]) => ({
      id, name: id, type: 'scanner', version: '1.0.0', categories, license: { spdx: 'Apache-2.0', restrictions: 'none' },
      image: `ghcr.io/exemple/${id}@${DIGEST}`, requires: { modules: [], feeds: [] }, conflicts: [],
      outputs: { sarif: { path: '/out/result.sarif', version: '2.1.0' } },
      scan: { inputs: ['repo'], command: [id], timeout_s: 300, network: 'none' },
    })
    await writeFile(paths.catalogIndexFile, JSON.stringify({ schema: 1, version: 1, generated_at: '2026-11-29T00:00:00Z', packs: [], modules: [entry('bandit', ['sast']), entry('gitleaks', ['secrets'])] }))
    await writeFile(paths.modulesStateFile, JSON.stringify({
      version: 1, updated_at: '2026-11-29T08:00:00Z', operations: [],
      modules: ['bandit', 'gitleaks'].map(id => ({ id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: '2026-11-29T08:00:00Z', options: {}, testbed: null, route: null, last_error: null })),
    }))
    await writeFile(paths.vigilanceStateFile, JSON.stringify({ version: 1, updated_at: '2026-11-29T08:00:00Z', retained: [], self_sbom: null }))
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_CATALOG_INDEX_FILE: paths.catalogIndexFile, NUXT_REQUESTS_DIR: join(root, 'requests') }))
    project = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
       VALUES ('app', 'App', 'git', 'https://forge.exemple.test/exemple/app.git', 'main',
               (SELECT id FROM profiles WHERE slug = 'complet'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
    const s = await enqueueScan(db.pool, { projectId: project, ref: 'main', commit: COMMIT, trigger: 'manual' })
    expect(await worker().dispatch()).toBe(1)
    await runJob((await pending())[0]!, [TARGET, bandit('B105', 'app/conf.py', 2, 'password = "x"')])
    await worker().collect()
    originScan = s.scanId
    findingId = (await db.pool.query<{ id: string }>(`SELECT id::text FROM findings WHERE rule_id = 'B602'`)).rows[0]!.id
  })

  afterAll(async () => {
    await closePool()
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('fix-schema : une sortie hors schéma ou un fichier changé n\'est jamais montrée comme correctif', async () => {
    const bad = await proposeTask([], { summary: 'x', confidence: 'certain', edits: [] })
    expect(await materializeFix(db.pool, bad, fixDeps)).toBeNull()
    expect((await db.pool.query('SELECT count(*)::int AS n FROM remediations')).rows[0].n).toBe(0)
    // Extrait annoncé différent du fichier relu : rejeté, aucune vérification lancée.
    const t = await proposeTask(SAFE)
    await db.pool.query(`UPDATE ai_tasks SET context = jsonb_set(context, '{excerpt_sha256}', to_jsonb($2::text)) WHERE id = $1`, [t, '0'.repeat(64)])
    const id = await materializeFix(db.pool, t, fixDeps)
    expect((await db.pool.query('SELECT state, verify_scan_id FROM remediations WHERE id = $1', [id])).rows[0]).toEqual({ state: 'rejected', verify_scan_id: null })
    expect(await pending()).toEqual([])
  })

  it('fix-verify : diff construit par la console, module seul rejoué sans cache, vérifié sans effet de bord', async () => {
    const before = await counts()
    const verdicts = (await db.pool.query('SELECT id, verdict FROM scans ORDER BY id')).rows
    const remId = await materializeFix(db.pool, await proposeTask(SAFE), fixDeps)
    const rem = (await db.pool.query('SELECT state, diff, diff_sha256, source_scan_id::text FROM remediations WHERE id = $1', [remId])).rows[0]
    expect(rem.state).toBe('verifying')
    expect(rem.source_scan_id).toBe(originScan)
    expect(rem.diff).toContain('-    subprocess.call("tar czf out.tgz " + name, shell=True)')
    const { job, state, verification } = await verifyRound([bandit('B105', 'app/conf.py', 2, 'password = "x"')])
    expect(job.verify).toBe(true)
    expect(job.cache).toBe(false)
    expect(job.modules.map(m => m.id)).toEqual(['bandit'])
    expect(job.patch).toEqual({ diff: rem.diff, target_path: 'app/run.py' })
    expect(job.source).toMatchObject({ kind: 'git', commit: COMMIT })
    expect(state).toBe('verified')
    expect(verification).toMatchObject({ verified: true, reason: 'verified', module: 'bandit', image_digest: DIGEST, target: { gone: true } })
    // Aucun effet de bord : ni résultat, ni verdict, ni liste, ni statut de forge.
    expect(await counts()).toEqual(before)
    const scan = (await db.pool.query('SELECT trigger, status, verdict FROM scans WHERE id = $1', [job.scan_id])).rows[0]
    expect(scan).toEqual({ trigger: 'verify', status: 'done', verdict: null })
    expect((await db.pool.query('SELECT id, verdict FROM scans WHERE id <> $1 ORDER BY id', [job.scan_id])).rows).toEqual(verdicts.filter(v => v.id !== job.scan_id))
    const list = await listScans(db.pool, { limit: 50, offset: 0 } as Parameters<typeof listScans>[1])
    expect(list.items.some((s: { trigger: string }) => s.trigger === 'verify')).toBe(false)
    expect((await db.pool.query('SELECT count(*)::int AS n FROM forge_publications')).rows[0].n).toBe(0)
  })

  it('fix-one-active : une seule remédiation IA active par résultat', async () => {
    expect(await materializeFix(db.pool, await proposeTask(SAFE), fixDeps)).toBeNull()
    const active = (await db.pool.query(`SELECT count(*)::int AS n FROM remediations WHERE finding_id = $1 AND state IN ('proposed', 'verifying', 'verified', 'open')`, [findingId])).rows[0].n
    expect(active).toBe(1)
  })

  it('fix-pr : PR brouillon étiquetée, diff exact, jamais de fusion', async () => {
    const id = (await db.pool.query<{ id: string }>(`SELECT id::text FROM remediations WHERE state = 'verified'`)).rows[0]!.id
    const pr = await openRemediationPr(db.pool, id, prDeps)
    expect(pr.number).toBe(42)
    expect(opened[0]!.labels).toEqual(['proposé par IA'])
    const plain = opened[0]!.body.replace(/\\/g, '')
    expect(plain).toContain('modele-test:7b')
    expect(plain).toContain('sha256:feed')
    expect(opened[0]!.body).toContain('```diff')
    expect(opened[0]!.body).toMatch(/jamais fusionnée|never merged/)
    expect(commits[0]!.base).toBe('main')
    expect(commits[0]!.branch).toMatch(/^scanoria\/fix-[0-9a-f]{8}$/)
    expect(commits[0]!.files[0]!.content).toContain('subprocess.call(["tar", "czf", "out.tgz", name])')
    const row = (await db.pool.query('SELECT state, pr_external_id, pr_url FROM remediations WHERE id = $1', [id])).rows[0]
    expect(row).toEqual({ state: 'open', pr_external_id: '42', pr_url: 'https://forge.exemple.test/exemple/app/pulls/42' })
    await expect(openRemediationPr(db.pool, id, prDeps)).rejects.toMatchObject({ code: 'E_REMEDIATION_OPEN' })
    // L'écrivain de remédiation n'expose aucune fusion.
    const w = remediationWriter({ kind: 'forgejo', base_url: 'https://forge.exemple.test', token: 'jeton-factice' }, { consoleUrl: null })
    expect(Object.keys(w).sort()).toEqual(['branchHead', 'commitFiles', 'kind', 'openDraftPullRequest', 'pullRequestState', 'readFile'])
  })

  it('fix-reject : résultat encore présent ou nouveau résultat dans le fichier modifié', async () => {
    await db.pool.query(`UPDATE remediations SET state = 'closed' WHERE state = 'open'`)
    const still = await materializeFix(db.pool, await proposeTask([{ start_line: 6, end_line: 6, replacement: '    return "archive.tgz"' }]), fixDeps)
    const r1 = await verifyRound([TARGET])
    expect(r1.state).toBe('rejected')
    expect(r1.verification).toMatchObject({ verified: false, reason: 'target-still-present' })
    await expect(openRemediationPr(db.pool, still!, prDeps)).rejects.toBeInstanceOf(OpenPrError)
    await materializeFix(db.pool, await proposeTask(SAFE), fixDeps)
    const r2 = await verifyRound([bandit('B603', 'app/run.py', 5, 'subprocess.call([...])')])
    expect(r2.state).toBe('rejected')
    expect(r2.verification).toMatchObject({ reason: 'new-findings', new_in_changed_files: [{ rule: 'B603', path: 'app/run.py', line: 5 }] })
  })

  it('fix-stale : fichier modifié sur la branche par défaut depuis la vérification, aucune PR', async () => {
    await materializeFix(db.pool, await proposeTask(SAFE), fixDeps)
    const r = await verifyRound([])
    expect(r.state).toBe('verified')
    const id = (await db.pool.query<{ id: string }>(`SELECT id::text FROM remediations WHERE verify_scan_id = $1`, [r.job.scan_id])).rows[0]!.id
    headContent = `${FILE}# changé\n`
    const before = opened.length
    await expect(openRemediationPr(db.pool, id, prDeps)).rejects.toMatchObject({ code: 'E_REMEDIATION_STALE' })
    expect(opened.length).toBe(before)
    headContent = FILE
  })

  it('remediation-renovate : une remédiation par dépendance, priorités H3, jamais fusionnée', async () => {
    await db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, vuln_ids, package)
       VALUES ($1, $2, 'osv-scanner', 'GHSA-xvch-5gv4-984h', 'sca', 'critical', 'minimist', '{CVE-2021-44906}', $3),
              ($1, $4, 'osv-scanner', 'GHSA-9wv6-86v2-598j', 'sca', 'high', 'requests', '{CVE-2024-35195}', $5)`,
      [project, '1'.repeat(64), JSON.stringify({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6'] }),
        '2'.repeat(64), JSON.stringify({ ecosystem: 'PyPI', name: 'requests', version: '2.31.0', fixed: ['2.32.0'] })])
    await db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev) VALUES ('CVE-2024-35195', true)`)
    const scan = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status)
       SELECT $1, 99, 'remediation', 8, 'remediation:main', profile_id, gate_id, 'ingesting' FROM projects WHERE id = $1 RETURNING id::text`, [project])).rows[0]!.id
    const dir = join(root, 'renovate-out')
    await mkdir(dir, { recursive: true })
    const pr = (n: number, name: string, branch: string) => ({
      ruleId: 'renovate/pull-request', level: 'note', message: { text: `PR ${n}` },
      properties: { branch, pr_number: n, pr_title: `fix(deps): ${name}`, result: 'done', upgrades: [{ datasource: name === 'minimist' ? 'npm' : 'pypi', name, from: '1', to: '2', manager: 'npm', package_file: 'package.json' }] },
    })
    await writeFile(join(dir, 'renovate.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'renovate' } }, results: [
      pr(7, 'minimist', 'scanoria/renovate-minimist'),
      pr(8, 'minimist', 'scanoria/renovate-minimist-2'),
      pr(9, 'requests', 'scanoria/renovate-requests'),
      pr(10, 'evil', 'main'),
    ] }] }))
    const out = await recordRenovateModule(db.pool, { scanId: scan, resultDir: dir, outputs: { sarif: 'renovate.sarif' } })
    expect(out.count).toBe(3)
    const rows = (await db.pool.query(`SELECT package->>'name' AS name, package->>'kev' AS kev, (package->>'priority')::int AS priority, state, pr_external_id
                                         FROM remediations WHERE source = 'renovate' ORDER BY pr_external_id`)).rows
    // PR 8 (même dépendance que la 7) n'est pas suivie ; la branche « main » n'est jamais une PR Renovate.
    expect(rows).toEqual([
      { name: 'minimist', kev: 'false', priority: 60, state: 'open', pr_external_id: '7' },
      { name: 'requests', kev: 'true', priority: 90, state: 'open', pr_external_id: '9' },
    ])
    expect((await db.pool.query(`SELECT count(*)::int AS n FROM remediations WHERE state = 'merged'`)).rows[0].n).toBe(0)
  })
})
