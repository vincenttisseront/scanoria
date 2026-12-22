// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.15 : analyse du code local demandée par MCP, contre un vrai PostgreSQL 16,
// un vrai serveur HTTP et un faux runner :
// - ticket d'envoi à usage unique, lié à un projet et à un jeton, revérifié ;
// - archive reconnue par son en-tête, bornée, supprimée après l'analyse ;
// - seuls les modules sans réseau sont lancés ;
// - rien n'est écrit dans les résultats, le verdict ni l'activité du projet ;
// - résultats lisibles par la seule personne qui a envoyé le code.

import { execFile } from 'node:child_process'
import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness, type Json } from '../helpers/console-harness'
import mcpRoute, { badMcpTokenLimiter } from '../../server/routes/mcp.post'
import uploadRoute from '../../server/routes/mcp/upload.put'
import { loadWorkerConfig, type WorkerConfig } from '../../server/scans/config'
import { enqueueScan } from '../../server/scans/enqueue'
import { defaultIntegrations, type Integrations } from '../../server/scans/integrations'
import { ScanWorker } from '../../server/scans/worker'
import type { ScanJob } from '../../server/scans/contract'
import { LOCAL_MAX_BYTES, createTicket, uploadCommand } from '../../server/scans/local'

const run = promisify(execFile)
const DIGEST = `sha256:${'a'.repeat(64)}`
// En-tête gzip : la console ne lit que lui, le runner seul extrait.
const ARCHIVE = Buffer.concat([Buffer.from([0x1f, 0x8b, 0x08, 0x00]), Buffer.alloc(64)])

describe.skipIf(!DATABASE_URL)('MCP : analyse du code local (PostgreSQL réel)', () => {
  let h: Harness
  let server: Server
  let base = ''
  let owner: Client
  let other: Client
  let viewer: Client
  let cfg: WorkerConfig
  let paths: { modulesStateFile: string, catalogIndexFile: string }
  let project = ''
  let rpcId = 0
  const tokens: Record<string, string> = {}
  const q = <T = Record<string, unknown>>(sql: string, p: unknown[] = []) => h.db.pool.query(sql, p).then(r => r.rows as T[])

  const integrations: Integrations = { ...defaultIntegrations, runProjectSchedules: async () => {} }
  const worker = () => new ScanWorker(h.db.pool, cfg, paths, integrations, () => {})

  const call = async (token: string, name: string, args: Record<string, unknown> = {}) => {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'accept': 'application/json, text/event-stream', 'authorization': `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method: 'tools/call', params: { name, arguments: args } }),
    })
    const data = await res.json() as { result?: { isError: boolean, structuredContent: Json, content: { text: string }[] } }
    return { isError: data.result?.isError ?? true, data: data.result?.structuredContent ?? {}, text: data.result?.content?.[0]?.text ?? JSON.stringify(data) }
  }
  const upload = async (authorization: string | null, body: Buffer = ARCHIVE) => {
    const res = await fetch(`${base}/mcp/upload`, {
      method: 'PUT',
      headers: authorization ? { authorization } : {},
      body: new Uint8Array(body),
    })
    return { status: res.status, data: await res.json() as Json }
  }
  const prepare = async (token = tokens.owner!) => {
    const r = await call(token, 'prepare_local_scan', { project: 'poste' })
    expect(r.isError, r.text).toBe(false)
    return r.data as { upload_url: string, authorization: string, command: string, max_bytes: number }
  }
  const newToken = async (client: Client, scopes: string[]) => {
    const r = await h.call('/api/account/mcp-tokens', { method: 'POST', client, json: { name: `poste-${++rpcId}`, scopes } })
    expect(r.status, JSON.stringify(r.data)).toBe(201)
    return r.data.token as string
  }
  const uploads = async () => (await readdir(join(h.root, 'uploads'))).length
  const pending = async () => (await readdir(join(cfg.scansDir, 'jobs', 'incoming'))).sort()

  /** Faux runner : un résultat gitleaks par module lancé qui s'appelle gitleaks. */
  async function runJob(): Promise<ScanJob> {
    const [file] = await pending()
    const path = join(cfg.scansDir, 'jobs', 'incoming', file!)
    const job = JSON.parse(await readFile(path, 'utf8')) as ScanJob
    await rm(path)
    const dir = join(cfg.scansDir, 'results', job.id)
    for (const m of job.modules) {
      await mkdir(join(dir, m.id), { recursive: true })
      const results = m.id === 'gitleaks'
        ? [{ ruleId: 'aws-access-token', level: 'error', message: { text: 'clé trouvée' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'app/conf.py' }, region: { startLine: 3, snippet: { text: 'KEY = "valeur-factice"' } } } }] }]
        : []
      await writeFile(join(dir, m.id, 'result.sarif'), JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: m.id, rules: [] } }, results }] }))
    }
    await writeFile(join(dir, 'result.json'), JSON.stringify({
      schema: 1, id: job.id, scan_id: job.scan_id, status: 'ok', error: null,
      started_at: '2026-12-22T10:00:00Z', finished_at: '2026-12-22T10:01:00Z',
      source: { kind: job.source.kind, commit: null, history: 'shallow', files: 2, bytes: 100, skipped: [] },
      modules: job.modules.map(m => ({
        id: m.id, version: m.version, status: 'ok', error: null, image_digest: DIGEST, feeds: [],
        started_at: '2026-12-22T10:00:00Z', finished_at: '2026-12-22T10:00:05Z', exit_code: 0,
        outputs: { sarif: `${m.id}/result.sarif` }, log: null, stats: { duration_ms: 1000, peak_memory_mb: 50, cpu_ms: 500 },
      })),
    }))
    return job
  }

  beforeAll(async () => {
    h = await startHarness('mcp-local')
    const entry = (id: string, network: string) => ({
      id, name: id, type: 'scanner', version: '1.0.0', categories: ['secrets'], license: { spdx: 'MIT', restrictions: 'none' },
      image: `ghcr.io/exemple/${id}@${DIGEST}`, requires: { modules: [], feeds: [] }, conflicts: [],
      outputs: { sarif: { path: '/out/result.sarif', version: '2.1.0' } },
      scan: { inputs: ['repo', 'archive'], command: [id], timeout_s: 300, network },
    })
    const installed = (id: string) => ({ id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: '2026-12-22T08:00:00Z', options: {}, testbed: null, route: null, last_error: null })
    await h.setModules(
      { version: 1, updated_at: '2026-12-22T08:00:00Z', operations: [], modules: [installed('gitleaks'), installed('bavard')] },
      // « bavard » parle au relais IA : jamais lancé sur du code local.
      { schema: 1, version: 1, generated_at: '2026-12-22T00:00:00Z', packs: [], modules: [entry('gitleaks', 'none'), entry('bavard', 'ai-relay')] })
    paths = { modulesStateFile: join(h.root, 'modules-state.json'), catalogIndexFile: join(h.root, 'catalog-index.json') }
    for (const d of ['scans/jobs/tmp', 'scans/jobs/incoming', 'scans/results', 'logs']) await mkdir(join(h.root, d), { recursive: true })
    cfg = { ...loadWorkerConfig({}), scansDir: join(h.root, 'scans'), runnerStateFile: join(h.root, 'runner.json'), scanLogsDir: join(h.root, 'logs'),
      heartbeatFile: join(h.root, 'worker.json'), retryBaseS: 0, resultMarginS: 60 }
    await writeFile(cfg.runnerStateFile, JSON.stringify({ slots: 4, busy: 0, updated_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z') }))

    const app = createApp()
    app.use(defineEventHandler((event) => {
      event.context.clientAddress = getHeader(event, 'x-real-ip') ?? '192.0.2.30'
    }))
    const router = createRouter()
    router.post('/mcp', mcpRoute)
    router.put('/mcp/upload', uploadRoute)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

    owner = await h.login('local-owner', 'operator')
    other = await h.login('local-other', 'operator')
    viewer = await h.login('local-viewer', 'viewer')
    tokens.owner = await newToken(owner, ['read', 'scan'])
    tokens.other = await newToken(other, ['read', 'scan'])
    tokens.viewer = await newToken(viewer, ['read'])
    project = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
       VALUES ('poste', 'poste', 'git', 'https://forge.exemple.test/exemple/poste.git', 'main',
               (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`))[0]!.id
    await q(`INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out)
             VALUES ('discret', 'discret', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), true)`)
  }, 60_000)

  afterAll(async () => {
    await new Promise(r => server?.close(r))
    await h?.close()
  })

  beforeEach(() => {
    badMcpTokenLimiter.reset('192.0.2.30')
  })

  it('ticket : portée scan, projet visible, empreinte seule en base', async () => {
    expect((await call(tokens.viewer!, 'prepare_local_scan', { project: 'poste' })).isError).toBe(true)
    expect((await call(tokens.owner!, 'prepare_local_scan', { project: 'discret' })).text).toContain('E_NOT_FOUND')
    const t = await prepare()
    expect(t.authorization).toMatch(/^Upload scu_[A-Za-z0-9_-]{43}$/)
    expect(t.upload_url).toMatch(/^https:\/\/[^/]+\/mcp\/upload$/)
    expect(t.command).toBe(uploadCommand(t.authorization.slice('Upload '.length), t.upload_url))
    expect(t.command).not.toContain(tokens.owner!)
    expect(t.max_bytes).toBe(LOCAL_MAX_BYTES)
    const rows = JSON.stringify(await q('SELECT * FROM local_upload_tickets'))
    expect(rows).not.toContain(t.authorization.slice('Upload '.length))
    await q('DELETE FROM local_upload_tickets')
  })

  it('envoi : ni jeton MCP, ni ticket inconnu, ni format inconnu, ni ticket rejoué', async () => {
    expect((await upload(null)).status).toBe(401)
    expect((await upload(`Bearer ${tokens.owner}`)).status).toBe(401)
    expect((await upload(`Upload scu_${'x'.repeat(43)}`)).status).toBe(401)
    const t = await prepare()
    const bad = await upload(t.authorization, Buffer.from('pas une archive'))
    expect(bad).toMatchObject({ status: 400, data: { error: 'E_ARCHIVE_FORMAT' } })
    expect((await upload(t.authorization)).status).toBe(401)
    expect(await uploads()).toBe(0)
    expect((await q('SELECT 1 FROM mcp_scan_requests')).length).toBe(0)
    expect((await q('SELECT 1 FROM scans WHERE trigger = \'local\'')).length).toBe(0)
  })

  it('envoi refusé si le jeton est révoqué ou le projet devenu invisible', async () => {
    const t = await prepare()
    await q('UPDATE projects SET ai_opt_out = true WHERE id = $1', [project])
    expect((await upload(t.authorization)).status).toBe(404)
    await q('UPDATE projects SET ai_opt_out = false WHERE id = $1', [project])
    const revoked = await newToken(owner, ['read', 'scan'])
    const u = await prepare(revoked)
    await q(`UPDATE mcp_tokens SET revoked_at = now() WHERE prefix = $1`, [revoked.slice(0, 8)])
    expect((await upload(u.authorization)).status).toBe(401)
    expect(await uploads()).toBe(0)
  })

  it('analyse isolée : modules sans réseau, rien dans le projet, résultats pour l\'expéditeur seul', async () => {
    const t = await prepare()
    const sent = await upload(t.authorization)
    expect(sent.status, JSON.stringify(sent.data)).toBe(201)
    const scanId = sent.data.scan_id as string
    expect(await uploads()).toBe(1)
    expect((await q('SELECT 1 FROM mcp_scan_requests WHERE scan_id = $1', [scanId])).length).toBe(1)

    expect(await worker().dispatch()).toBe(1)
    const job = await runJob()
    expect(job.source.kind).toBe('archive')
    expect(job.cache).toBe(false)
    expect(job.modules.map(m => m.id)).toEqual(['gitleaks'])
    await worker().collect()

    const [scan] = await q('SELECT status, verdict, trigger, ref, commit_sha FROM scans WHERE id = $1', [scanId])
    expect(scan).toEqual({ status: 'done', verdict: null, trigger: 'local', ref: 'local', commit_sha: null })
    expect(await uploads()).toBe(0)
    expect((await q('SELECT 1 FROM findings')).length).toBe(0)
    expect((await q('SELECT 1 FROM scan_findings WHERE scan_id = $1', [scanId])).length).toBe(0)
    expect((await q('SELECT 1 FROM ai_tasks WHERE subject_id = $1', [scanId])).length).toBe(0)

    const waited = await call(tokens.owner!, 'wait_for_verdict', { scan_id: scanId, timeout_s: 1 })
    expect(waited.data).toMatchObject({ done: true, verdict: null })
    const mine = await call(tokens.owner!, 'get_local_findings', { scan_id: scanId })
    expect(mine.isError, mine.text).toBe(false)
    expect(mine.data).toMatchObject({ done: true, complete: true, new: 1, total: 1 })
    expect(mine.data.items[0]).toMatchObject({ rule_id: 'aws-access-token', path: 'app/conf.py', start_line: 3, known: null })
    // Extrait d'un secret : masqué comme à l'ingestion.
    expect(mine.text).not.toContain('valeur-factice')

    for (const tool of ['get_local_findings', 'get_scan', 'get_verdict', 'get_scan_log', 'cancel_scan']) {
      const r = await call(tokens.other!, tool, tool === 'get_scan_log' ? { scan_id: scanId, module: 'gitleaks' } : { scan_id: scanId })
      expect(r.text, tool).toContain('E_NOT_FOUND')
    }
    const listed = await call(tokens.other!, 'list_scans', { project: 'poste' })
    expect(listed.text).not.toContain(scanId)
    const detail = await h.call(`/api/projects/${project}`, { client: owner })
    expect(JSON.stringify(detail.data)).not.toContain(scanId)
    expect((await call(tokens.owner!, 'retry_scan', { scan_id: scanId })).text).toContain('prepare_local_scan')
    expect((await h.call(`/api/scans/${scanId}/retry`, { method: 'POST', client: owner, json: {} })).status).toBe(409)

    // Le même résultat déjà suivi dans le projet est reconnu, avec son statut.
    await q(`INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, status)
             SELECT $1, fingerprint, tool, rule_id, category, severity, title, path, 'confirmed' FROM local_findings WHERE scan_id = $2`, [project, scanId])
    const again = await call(tokens.owner!, 'get_local_findings', { scan_id: scanId })
    expect(again.data.new).toBe(0)
    expect(again.data.items[0].known).toMatchObject({ status: 'confirmed' })
    expect((await call(tokens.owner!, 'get_local_findings', { scan_id: scanId, only_new: true })).data.total).toBe(0)
    // L'analyse locale n'a pas déclaré ce résultat « corrigé » ni rattaché à elle.
    expect((await q('SELECT status, last_scan_id FROM findings'))[0]).toEqual({ status: 'confirmed', last_scan_id: null })
  }, 60_000)

  it('une analyse normale du projet garde tous les modules et ne fusionne jamais avec une locale', async () => {
    const t = await prepare()
    const sent = await upload(t.authorization)
    const normal = await enqueueScan(h.db.pool, { projectId: project, ref: 'main', trigger: 'manual' })
    expect(normal.merged).toBe(false)
    expect(normal.scanId).not.toBe(sent.data.scan_id)
    expect(await uploads()).toBe(1)
    const cancelled = await call(tokens.owner!, 'cancel_scan', { scan_id: sent.data.scan_id as string })
    expect(cancelled.isError, cancelled.text).toBe(false)
    // Annulée : le code envoyé est supprimé tout de suite.
    expect(await uploads()).toBe(0)
    expect(await worker().dispatch()).toBe(1)
    const job = await runJob()
    expect(job.scan_id).toBe(normal.scanId)
    expect(job.modules.map(m => m.id).sort()).toEqual(['bavard', 'gitleaks'])
    await worker().collect()
  }, 60_000)

  it('la commande rendue envoie les fichiers suivis et nouveaux, jamais les fichiers ignorés', async () => {
    const repo = join(h.root, 'depot')
    await mkdir(repo)
    await run('git', ['init', '-q'], { cwd: repo })
    await writeFile(join(repo, '.gitignore'), '.env\n')
    await writeFile(join(repo, 'app.py'), 'print(1)\n')
    await run('git', ['add', '.'], { cwd: repo })
    await writeFile(join(repo, 'nouveau module.py'), 'print(2)\n')
    await writeFile(join(repo, '.env'), 'CLE=factice\n')
    // La commande est reconstruite ici (ticket créé en base, adresse du serveur d'essai) :
    // son texte, comparé plus haut à celui que rend l'outil, ne vient pas d'une réponse HTTP.
    const [token] = await q<{ id: string }>(
      `SELECT t.id::text FROM mcp_tokens t JOIN users u ON u.id = t.user_id WHERE u.username = 'local-owner' AND t.revoked_at IS NULL LIMIT 1`)
    const { secret } = await createTicket(h.db.pool, { projectId: project, tokenId: token!.id })
    const { stdout } = await run('bash', ['-c', uploadCommand(secret, `${base}/mcp/upload`)], { cwd: repo })
    const sent = JSON.parse(stdout) as { scan_id: string }
    const [row] = await q<{ upload_id: string }>('SELECT upload_id::text FROM scans WHERE id = $1', [sent.scan_id])
    const list = await run('tar', ['-tzf', join(h.root, 'uploads', row!.upload_id, 'source.tar.gz')])
    expect(list.stdout.split('\n').filter(Boolean).sort()).toEqual(['.gitignore', 'app.py', 'nouveau module.py'])

    // Au-delà de la durée de garde, les journaux partent avec les résultats.
    await mkdir(join(cfg.scanLogsDir, sent.scan_id), { recursive: true })
    await worker().purgeOrphanLogs()
    expect(await readdir(cfg.scanLogsDir)).toContain(sent.scan_id)
    await q(`UPDATE scans SET queued_at = now() - interval '8 days' WHERE id = $1`, [sent.scan_id])
    await worker().purgeOrphanLogs()
    expect(await readdir(cfg.scanLogsDir)).not.toContain(sent.scan_id)
  }, 60_000)
})
