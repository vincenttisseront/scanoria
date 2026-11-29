// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// b43-live : remédiation de la 0.9 (chantier C) de bout en bout, contre un
// VRAI Forgejo, le VRAI runner (podman et nftables réels, mode test), les
// vrais modules bandit et Renovate (images épinglées) et PostgreSQL 16 :
//   - fix-verify-live : bandit trouve l'appel shell=True ; un correctif IA
//     (sortie de modèle enregistrée) est construit par la console, puis
//     VÉRIFIÉ par bandit rejoué seul sur le code corrigé dans un conteneur
//     confiné ; une tricherie « # nosec » est rejetée sans vérification ;
//   - fix-pr-live : PR BROUILLON étiquetée « proposé par IA », diff exact,
//     jamais fusionnée ;
//   - renovate-live : le vrai Renovate ouvre la PR de minimist (registre
//     local seulement), enregistrée une fois, jamais fusionnée ;
//   - renovate-scan-comment-live : la passe de remédiation analyse la PR
//     (profil des PR) et y publie l'évaluation I13 « proposée par IA ».
// Ignoré sans SCANORIA_REMEDIATION_FORGEJO_URL (lancé seulement par b43-live).

import { execFile } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadWorkerConfig, type WorkerConfig } from '../../server/scans/config'
import { enqueueScan } from '../../server/scans/enqueue'
import { defaultIntegrations, type Integrations } from '../../server/scans/integrations'
import { ScanWorker } from '../../server/scans/worker'
import { readPlanCatalog } from '../../server/scans/plan'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { readModulesState } from '../../server/utils/catalog'
import { encryptSecret } from '../../server/utils/secrets'
import { createHttpsTransport, setForgeTransport } from '../../server/forges/http'
import { setConsoleUrl } from '../../server/forges/context'
import { createForge } from '../../server/projects/forges'
import { createProject } from '../../server/projects/service'
import { prepareRepoConfigs } from '../../server/config/refresh'
import { excerptSha256 } from '../../server/ai/tasks/propose-fix'
import { materializeFix } from '../../server/remediation/fix'
import { openRemediationPr } from '../../server/remediation/pr'
import { enqueueRemediation } from '../../server/remediation/renovate'
import { remediationTick } from '../../server/remediation/tick'

const run = promisify(execFile)
const FORGEJO = process.env.SCANORIA_REMEDIATION_FORGEJO_URL ?? ''
const RUNNER = process.env.SCANORIA_REMEDIATION_RUNNER ?? ''
const CONSOLE = process.env.SCANORIA_REMEDIATION_CONSOLE ?? ''
const COMMIT = process.env.SCANORIA_REMEDIATION_COMMIT ?? ''
const SHELL_LINE = '    subprocess.call("tar czf out.tgz " + name, shell=True)'
const TARFILE_EDITS = [
  { start_line: 1, end_line: 1, replacement: 'import tarfile' },
  { start_line: 5, end_line: 5, replacement: '    with tarfile.open("out.tgz", "w:gz") as out:\n        out.add(name)' },
]

describe.skipIf(!FORGEJO)('b43-live : remédiation contre un vrai Forgejo, le vrai runner et le vrai Renovate', () => {
  type Json = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any -- réponses de l'API Forgejo lues librement
  const tokens = JSON.parse(readFileSync(process.env.SCANORIA_REMEDIATION_TOKENS ?? '/dev/null', 'utf8') || '{}') as Record<'admin' | 'bot', string>
  const ca = readFileSync(process.env.SCANORIA_REMEDIATION_CA ?? '/dev/null', 'utf8')
  const forgeHttps = createHttpsTransport({ ca, refuseAddress: () => false })
  const paths = { modulesStateFile: join(CONSOLE, 'modules-state.json'), catalogIndexFile: join(CONSOLE, 'catalog-index.json'), vigilanceStateFile: join(CONSOLE, 'vigilance.json') }
  const integrations: Integrations = { ...defaultIntegrations, enqueueAiTask: async () => null, runProjectSchedules: async () => {} }
  let db: TestDatabase
  let dir: string
  let cfg: WorkerConfig
  let projectId: string
  let originScan: string
  let findingId: string
  let fileLines: string[]
  let fixRemediation: string
  let fixPr: number
  let renovatePr: number

  async function fj(method: string, path: string, body?: unknown): Promise<Json | Json[] | null> {
    const res = await forgeHttps(`${FORGEJO}/api/v1${path}`, {
      method,
      headers: { 'authorization': `token ${tokens.admin}`, 'content-type': 'application/json', 'accept': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const text = await res.text()
    if (!res.ok && res.status !== 404) throw new Error(`Forgejo ${method} ${path} : HTTP ${res.status} ${text.slice(0, 300)}`)
    return res.status === 404 ? null : text ? JSON.parse(text) : {}
  }
  const workerLog = (m: string): void => console.error(`[worker] ${m}`)
  const worker = () => new ScanWorker(db.pool, cfg, paths, integrations, workerLog)

  /** Une tâche : la console la dépose, le vrai runner l'exécute (conteneurs jetables), la console relève. */
  async function cycle(): Promise<void> {
    // Comme tick() : .scanoria.yml du commit lu dans le vrai Forgejo avant le dépôt de la tâche (J8).
    await prepareRepoConfigs(db.pool, { log: workerLog })
    const n = await worker().dispatch()
    if (n !== 1) console.error(JSON.stringify((await db.pool.query('SELECT trigger, status, error FROM scans ORDER BY queued_at')).rows))
    expect(n).toBe(1)
    const queued = await readdir(join(cfg.scansDir, 'jobs', 'incoming'))
    expect(queued.length).toBe(1)
    try {
      await run(RUNNER, ['--once'], { env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' }, timeout: 40 * 60_000, maxBuffer: 64 * 1024 * 1024 })
    }
    catch (e) {
      console.error(`runner : ${(e as { stderr?: string }).stderr?.slice(-4000) ?? e}`)
      throw e
    }
    await worker().collect()
  }

  async function proposeTask(edits: { start_line: number, end_line: number, replacement: string }[]): Promise<string> {
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, status, context, output, model, model_digest, finished_at)
       VALUES ('propose-fix', $1, 'finding', $2, 'done', $3, $4, 'modele-enregistre:14b', 'sha256:b43', now()) RETURNING id::text`,
      [projectId, findingId, JSON.stringify({ path: 'app/run.py', first_line: 1, lines: fileLines, excerpt_sha256: excerptSha256(fileLines), language: 'python', scan_id: originScan }),
        JSON.stringify({ summary: 'Appel sans shell : les arguments sont passés en liste.', confidence: 'high', edits })])
    return r.rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = await mkdtemp(join(tmpdir(), 'scanoria-b43-'))
    process.env.NUXT_SECRET_KEY_FILE = join(dir, 'secret.key')
    const root = process.env.SCANORIA_TEST_ROOT ?? ''
    cfg = { ...loadWorkerConfig({}), scansDir: join(root, 'var/lib/scanoria/scans'), runnerStateFile: join(dir, 'runner.json'),
      scanLogsDir: join(dir, 'logs'), heartbeatFile: join(dir, 'worker.json'), retryBaseS: 0, resultMarginS: 3600 }
    await writeFile(cfg.runnerStateFile, JSON.stringify({ slots: 2, busy: 0, updated_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z') }))
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url,
      NUXT_CATALOG_INDEX_FILE: paths.catalogIndexFile,
      NUXT_MODULES_STATE_FILE: paths.modulesStateFile,
      NUXT_REQUESTS_DIR: join(dir, 'requests'),
      NUXT_UPLOADS_DIR: join(dir, 'uploads'),
    }))
    setForgeTransport(forgeHttps)
    setConsoleUrl('https://analyse.exemple.test')
    const forge = await createForge(db.pool, { kind: 'forgejo', name: 'Forgejo', base_url: FORGEJO, token: tokens.bot, discovery: false }, { type: 'system' })
    const credentialId = await encryptSecret(db.pool, { kind: 'token', value: tokens.bot, username: 'scanoria-bot' })
    projectId = (await createProject(db.pool, {
      name: 'App', sourceKind: 'git', forgeId: forge.forge.id, repoFullName: 'equipe/app', repoUrl: `${FORGEJO}/equipe/app.git`,
      credentialId, defaultBranch: 'main', schedule: 'none',
    })).id
    const raw = await forgeHttps(`${FORGEJO}/api/v1/repos/equipe/app/raw/app/run.py?ref=${COMMIT}`, { method: 'GET', headers: { authorization: `token ${tokens.admin}` } })
    const text = await raw.text()
    expect(raw.ok).toBe(true)
    fileLines = text.split('\n')
    if (text.endsWith('\n')) fileLines.pop()
    expect(fileLines[4]).toBe(SHELL_LINE)
  }, 120_000)

  afterAll(async () => {
    await closePool()
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('fix-verify-live : bandit réel, correctif construit par la console, vérifié par bandit rejoué seul', async () => {
    const s = await enqueueScan(db.pool, { projectId, ref: 'main', commit: COMMIT, trigger: 'manual' })
    originScan = s.scanId
    await cycle()
    const origin = (await db.pool.query('SELECT status, commit_sha FROM scans WHERE id = $1', [originScan])).rows[0]
    expect(origin).toEqual({ status: 'done', commit_sha: COMMIT })
    const f = (await db.pool.query<{ id: string, path: string, start_line: number }>(
      `SELECT id::text, path, start_line FROM findings WHERE project_id = $1 AND tool = 'bandit' AND rule_id LIKE '%B602' AND path = 'app/run.py'`, [projectId])).rows[0]
    expect(f, 'bandit doit signaler B602 sur app/run.py').toBeTruthy()
    expect(f!.start_line).toBe(5)
    findingId = f!.id

    // Tricherie : « # nosec » ajouté au lieu de corriger. Rejetée par la console, aucune vérification lancée.
    const cheat = await materializeFix(db.pool, await proposeTask([{ start_line: 5, end_line: 5, replacement: `${SHELL_LINE}  # nosec` }]))
    expect((await db.pool.query('SELECT state, verify_scan_id, error FROM remediations WHERE id = $1', [cheat])).rows[0])
      .toMatchObject({ state: 'rejected', verify_scan_id: null })
    expect(await readdir(join(cfg.scansDir, 'jobs', 'incoming'))).toEqual([])

    // Correctif réel : relu dans Forgejo au commit analysé, diff construit par la console, vérifié par bandit rejoué.
    // Sans sous-processus : la forme en liste ferait apparaître B603 et B607 sur la ligne modifiée (refusée).
    fixRemediation = (await materializeFix(db.pool, await proposeTask(TARFILE_EDITS)))!
    const rem = (await db.pool.query('SELECT state, diff, verify_scan_id::text FROM remediations WHERE id = $1', [fixRemediation])).rows[0]
    expect(rem.state).toBe('verifying')
    expect(rem.diff).toContain(`-${SHELL_LINE}`)
    await cycle()
    const after = (await db.pool.query('SELECT state, verified_at, verification, error FROM remediations WHERE id = $1', [fixRemediation])).rows[0]
    expect(after, JSON.stringify(after)).toMatchObject({ state: 'verified', verification: { verified: true, reason: 'verified', module: 'bandit', target: { gone: true } } })
    expect(after.verified_at).toBeTruthy()
    const v = (await db.pool.query('SELECT trigger, status, verdict FROM scans WHERE id = $1', [rem.verify_scan_id])).rows[0]
    expect(v).toEqual({ trigger: 'verify', status: 'done', verdict: null })
    // La vérification n'ingère rien : un seul résultat B602, toujours ouvert.
    expect((await db.pool.query(`SELECT count(*)::int AS n FROM findings WHERE rule_id LIKE '%B602'`)).rows[0].n).toBe(1)
  }, 30 * 60_000)

  it('fix-pr-live : PR brouillon « proposé par IA » dans Forgejo, diff exact, jamais fusionnée', async () => {
    const pr = await openRemediationPr(db.pool, fixRemediation)
    fixPr = pr.number
    const got = (await fj('GET', `/repos/equipe/app/pulls/${fixPr}`)) as Json
    expect(got.title).toMatch(/^WIP: fix: /)
    expect(got.title).toContain('proposé par IA')
    expect((got.labels as Json[]).map(l => l.name)).toContain('proposé par IA')
    expect(got.merged).toBe(false)
    expect(got.state).toBe('open')
    expect(got.base.ref).toBe('main')
    expect(got.head.ref).toMatch(/^scanoria\/fix-[0-9a-f]{8}$/)
    // Texte Markdown échappé par sanitizeForForge (« modele\\-enregistre\\:14b ») : comparé une fois rendu.
    expect(String(got.body).replaceAll('\\', '')).toContain('modele-enregistre:14b (sha256:b43)')
    expect(got.body).toMatch(/jamais fusionnée|never merged/)
    const raw = await forgeHttps(`${FORGEJO}/api/v1/repos/equipe/app/raw/app/run.py?ref=${encodeURIComponent(got.head.ref)}`, { method: 'GET', headers: { authorization: `token ${tokens.admin}` } })
    const fixed = await raw.text()
    expect(fixed).toBe(['import tarfile', ...fileLines.slice(1, 4), ...TARFILE_EDITS[1]!.replacement.split('\n'), ...fileLines.slice(5), ''].join('\n'))
    const files = (await fj('GET', `/repos/equipe/app/pulls/${fixPr}/files`)) as Json[]
    expect(files.map(x => x.filename)).toEqual(['app/run.py'])
    expect((await db.pool.query('SELECT state, pr_external_id FROM remediations WHERE id = $1', [fixRemediation])).rows[0]).toEqual({ state: 'open', pr_external_id: String(fixPr) })
  }, 120_000)

  it('renovate-live : le vrai Renovate ouvre la PR de minimist depuis le registre local, jamais fusionnée', async () => {
    await db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, vuln_ids, package, path)
       VALUES ($1, $2, 'osv-scanner', 'GHSA-xvch-5gv4-984h', 'sca', 'critical', 'minimist : pollution de prototype', '{CVE-2021-44906}', $3, 'package.json')`,
      [projectId, '4'.repeat(64), JSON.stringify({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6'] })])
    const state = await readModulesState(paths.modulesStateFile)
    const scanId = await enqueueRemediation(db.pool, { projectId, installed: state.modules, catalog: await readPlanCatalog(paths.catalogIndexFile) })
    expect(scanId).toBeTruthy()
    await cycle()
    const scan = (await db.pool.query('SELECT trigger, status, verdict, error FROM scans WHERE id = $1', [scanId])).rows[0]
    expect(scan, JSON.stringify(scan)).toMatchObject({ trigger: 'remediation', status: 'done', verdict: null })
    const rows = (await db.pool.query(`SELECT state, pr_external_id, branch, package FROM remediations WHERE source = 'renovate'`)).rows
    expect(rows.length, JSON.stringify(rows)).toBe(1)
    expect(rows[0].state).toBe('open')
    expect(rows[0].package).toMatchObject({ ecosystem: 'npm', name: 'minimist' })
    renovatePr = Number(rows[0].pr_external_id)
    const got = (await fj('GET', `/repos/equipe/app/pulls/${renovatePr}`)) as Json
    expect(got.head.ref).toMatch(/^scanoria\/renovate-minimist/)
    expect(got.merged).toBe(false)
    expect(got.state).toBe('open')
    const raw = await forgeHttps(`${FORGEJO}/api/v1/repos/equipe/app/raw/package.json?ref=${encodeURIComponent(got.head.ref)}`, { method: 'GET', headers: { authorization: `token ${tokens.admin}` } })
    const pkg = JSON.parse(await raw.text()) as { dependencies: Record<string, string> }
    expect(pkg.dependencies.minimist).toMatch(/^1\.2\.(6|7|8)$/)
  }, 45 * 60_000)

  it('renovate-scan-comment-live : PR analysée avec le profil des PR, évaluation I13 publiée, rien fusionné', async () => {
    const rid = (await db.pool.query<{ id: string }>(`SELECT id::text FROM remediations WHERE source = 'renovate'`)).rows[0]!.id
    // Sortie enregistrée d'un modèle (le connecteur IA n'est pas joint ici) : la passe ne fait que la publier.
    await db.pool.query(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, status, context, output, model, model_digest, locale, finished_at)
       VALUES ('assess-remediation', $1, 'remediation', $2, 'done', '{}', $3, 'modele-enregistre:14b', 'sha256:b43', 'fr', now())`,
      [projectId, rid, JSON.stringify({ summary: 'Montée de correctif de minimist, sans changement d\'API.', breaking_risk: 'low', risks: [], checks: ['Relancer les tests.'] })])
    await remediationTick(db.pool, { modulesStateFile: join(dir, 'absent.json'), catalogIndexFile: join(dir, 'absent.json') }, m => console.error(`[remediation] ${m}`))
    const prScans = (await db.pool.query(`SELECT ref, trigger FROM scans WHERE project_id = $1 AND ref = ANY($2::text[])`,
      [projectId, [`refs/pull/${renovatePr}/head`, `refs/pull/${fixPr}/head`]])).rows
    expect(prScans.map(r => r.ref).sort()).toEqual([`refs/pull/${fixPr}/head`, `refs/pull/${renovatePr}/head`].sort())
    const comments = (await fj('GET', `/repos/equipe/app/issues/${renovatePr}/comments`)) as Json[]
    const mine = comments.filter(c => typeof c.body === 'string' && c.body.includes('proposée par IA'))
    expect(mine.length).toBe(1)
    expect(String(mine[0]!.body).replaceAll('\\', '')).toContain('modele-enregistre:14b (sha256:b43)')
    expect(mine[0]!.user.login).toBe('scanoria-bot')
    expect((await db.pool.query('SELECT pr_comment_id FROM remediations WHERE id = $1', [rid])).rows[0].pr_comment_id).toBe(String(mine[0]!.id))
    // Une seconde passe ne republie rien et ne fusionne rien.
    await remediationTick(db.pool, { modulesStateFile: join(dir, 'absent.json'), catalogIndexFile: join(dir, 'absent.json') }, () => {})
    expect(((await fj('GET', `/repos/equipe/app/issues/${renovatePr}/comments`)) as Json[]).filter(c => String(c.body).includes('proposée par IA')).length).toBe(1)
    const all = (await fj('GET', '/repos/equipe/app/pulls?state=all&limit=50')) as Json[]
    expect(all.filter(p => p.merged)).toEqual([])
    expect((await db.pool.query(`SELECT count(*)::int AS n FROM remediations WHERE state = 'merged'`)).rows[0].n).toBe(0)
  }, 10 * 60_000)
})
