// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I22 (0.10, chantier E, contrat 53) contre PostgreSQL et le faux serveur
// Ollama : cartographie lue dans le dossier de résultats après le verdict,
// enregistrée même sans connecteur, dédupliquée par commit, indice LLM par
// l'inventaire K7 ; propositions IA bornées à la cartographie (aucun chemin
// ni port inventé, garak écarté hors application LLM, mentions neutralisées) ;
// projet « aucun envoi à l'IA » et cloisonnement ; rôle scanoria-ai.

import { randomBytes, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type pg from 'pg'
import { createTestDatabase, DATABASE_URL, type TestDatabase } from '../helpers/db'
import { startFakeOllama, type FakeOllama } from '../helpers/fake-ollama'
import { AiService } from '../../server/ai/service'
import { OllamaClient } from '../../server/ai/ollama'
import { loadEndpoint, type AiEndpoint } from '../../server/ai/config'
import { clearConnectorCache, enqueueAiTask } from '../../server/ai/enqueue'
import { enqueueAfterVerdict } from '../../server/ai/hooks'
import { buildAttackSurface, requestProposals } from '../../server/surface'
import { surfaceView } from '../../server/surface/view'

const GRANTS = fileURLToPath(new URL('../../../src/rootfs/usr/share/scanoria/sql/ai-grants.sql', import.meta.url))
const RECORDED = readFileSync(fileURLToPath(new URL('../../../modules/surface-index/tests/recorded.sarif', import.meta.url)), 'utf8')
const DIGEST = `sha256:${'e'.repeat(64)}`

describe.skipIf(!DATABASE_URL)('surface d\'attaque (I22, PostgreSQL réel, faux Ollama)', () => {
  let db: TestDatabase
  let pool: pg.Pool
  let fake: FakeOllama
  let dir: string
  let scansDir: string
  let alpha: string
  let beta: string
  let hidden: string
  let scanNo = 0

  const endpointFile = () => join(dir, 'ai.json')
  const writeEndpoint = (ep: AiEndpoint | null) => {
    if (ep) writeFileSync(endpointFile(), JSON.stringify(ep))
    else rmSync(endpointFile(), { force: true })
    clearConnectorCache()
  }
  const active = (): AiEndpoint => ({
    version: 1, enabled: true, url: `http://ollama.exemple.test:${fake.port}`, scheme: 'http', host: 'ollama.exemple.test',
    port: fake.port, addresses: ['127.0.0.1'], insecure: true, token: false, ca: false, literal: false, pinned_at: '2026-11-29T09:00:00Z',
  })
  const makeService = (q: pg.Pool | pg.PoolClient = pool) => new AiService({
    db: q,
    loadEndpoint: () => loadEndpoint(endpointFile()),
    clientFor: async ep => new OllamaClient({ scheme: ep.scheme, host: ep.host, port: ep.port, addresses: ep.addresses }),
  })
  const drain = async (s = makeService(), max = 200) => {
    for (let i = 0; i < max; i++) {
      const r = await s.tick()
      if (r.state === 'idle') return r
      if (r.state === 'waiting' && r.ms > 0) return r
    }
    throw new Error('queue did not drain')
  }

  /** Analyse terminée avec la sortie surface-index donnée dans le dossier de résultats. */
  async function scanWith(project: string, sarif: string | null, commit = randomBytes(20).toString('hex')): Promise<{ scanId: string, commit: string }> {
    const jobId = randomUUID()
    const scanId = (await pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, job_id, finished_at)
       SELECT $1, $2, 'manual', 50, 'main', $3, profile_id, gate_id, 'done', 'passed', $4, now() FROM projects WHERE id = $1 RETURNING id::text`,
      [project, ++scanNo, commit, jobId])).rows[0]!.id
    const d = join(scansDir, 'results', jobId)
    mkdirSync(join(d, 'surface-index'), { recursive: true })
    const status = sarif === null ? 'error' : 'ok'
    if (sarif !== null) writeFileSync(join(d, 'surface-index', 'surface.sarif'), sarif)
    writeFileSync(join(d, 'surface-index', 'module.log'), 'ok\n')
    writeFileSync(join(d, 'result.json'), JSON.stringify({
      schema: 1, id: jobId, scan_id: scanId, status: 'ok', error: null,
      started_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:01:00Z',
      source: { kind: 'archive', commit: null, history: 'none', files: 9, bytes: 100, skipped: [] },
      modules: [{
        id: 'surface-index', version: '1.0.0', status, error: null, image_digest: DIGEST, feeds: [],
        started_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:00:05Z', exit_code: 0,
        outputs: status === 'ok' ? { sarif: 'surface-index/surface.sarif' } : {}, log: 'surface-index/module.log',
      }],
    }))
    await pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'surface-index', '1.0.0', $2)`, [scanId, status])
    return { scanId, commit }
  }
  const surfaces = async (project: string) => (await pool.query<{ id: string, ai_task_id: string | null }>('SELECT id::text, ai_task_id::text FROM attack_surfaces WHERE project_id = $1', [project])).rows

  beforeAll(async () => {
    db = await createTestDatabase()
    pool = db.pool
    fake = await startFakeOllama()
    dir = mkdtempSync(join(tmpdir(), 'scanoria-surface-'))
    scansDir = join(dir, 'scans')
    mkdirSync(join(scansDir, 'results'), { recursive: true })
    process.env.NUXT_AI_ENDPOINT_FILE = endpointFile()
    writeEndpoint(null)
    const mk = async (slug: string, opt = false) => (await pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $2) RETURNING id::text`,
      [slug, opt])).rows[0]!.id
    alpha = await mk('alpha')
    beta = await mk('beta')
    hidden = await mk('hidden', true)
  })

  afterAll(async () => {
    delete process.env.NUXT_AI_ENDPOINT_FILE
    clearConnectorCache()
    await fake?.close()
    if (dir) rmSync(dir, { recursive: true, force: true })
    await db?.drop()
  })

  it('sans connecteur : cartographie enregistrée après le verdict, aucune tâche IA', async () => {
    const { scanId, commit } = await scanWith(alpha, RECORDED)
    await enqueueAfterVerdict(pool, { scanId, projectId: alpha, scansDir })
    const rows = await surfaces(alpha)
    expect(rows).toHaveLength(1)
    expect(rows[0]!.ai_task_id).toBeNull()
    const v = await surfaceView(pool, alpha, 'fr')
    expect(v.surface?.commit_sha).toBe(commit)
    expect(v.surface!.data.totals.routes).toBeGreaterThanOrEqual(11)
    expect(v.ai).toMatchObject({ connector: false, status: 'none', output: null })
    // Rien de la cartographie n'est un extrait de code.
    expect(JSON.stringify(v.surface!.data)).not.toMatch(/def |function |@app\.|require\(/)
    // Même commit, autre analyse : dédupliquée.
    expect(await buildAttackSurface(pool, alpha, commit, { scansDir })).toMatchObject({ id: rows[0]!.id, created: false })
  })

  it('sortie absente, en échec ou malformée : rien, sans erreur', async () => {
    const a = await scanWith(beta, null)
    await enqueueAfterVerdict(pool, { scanId: a.scanId, projectId: beta, scansDir })
    const b = await scanWith(beta, '{pas du json')
    await enqueueAfterVerdict(pool, { scanId: b.scanId, projectId: beta, scansDir })
    const c = await scanWith(beta, JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'gitleaks' } }, results: [] }] }))
    await enqueueAfterVerdict(pool, { scanId: c.scanId, projectId: beta, scansDir })
    expect(await surfaces(beta)).toHaveLength(0)
    expect(await buildAttackSurface(pool, beta, 'not-a-commit', { scansDir })).toBeNull()
    expect((await surfaceView(pool, beta, 'en')).surface).toBeNull()
  })

  it('avec connecteur : propositions bornées à la cartographie, marquées du modèle', async () => {
    writeEndpoint(active())
    const { scanId } = await scanWith(alpha, RECORDED)
    await enqueueAfterVerdict(pool, { scanId, projectId: alpha, scansDir })
    const rows = await surfaces(alpha)
    const latest = rows.find(r => r.ai_task_id)!
    expect(latest).toBeTruthy()
    await drain()
    const v = await surfaceView(pool, alpha, 'fr')
    expect(v.ai.status).toBe('done')
    const out = v.ai.output!
    expect(v.ai.model).toBeTruthy()
    expect(v.ai.model_digest).toBeTruthy()
    const known = new Set([...v.surface!.data.routes.map(r => r.path), ...v.surface!.data.openapi.map(o => o.path), ...v.surface!.data.forms.map(f => f.action)])
    expect(out.paths.length).toBeGreaterThan(0)
    expect(out.paths.every(p => known.has(p.path))).toBe(true)
    expect(out.paths.some(p => p.path === '/invented/admin')).toBe(false)
    const ports = new Set(v.surface!.data.entrypoints.map(e => e.port))
    expect(out.targets.every(t => t.port === null || ports.has(t.port))).toBe(true)
    expect(out.targets.find(t => t.label === 'Invented')).toMatchObject({ port: null, base_path: '/' })
    expect(out.profile.modules).not.toContain('garak')
    expect(out.scenarios).toEqual([])
    expect(out.summary).not.toMatch(/(^|\s)@admin\b/)
    // Le code analysé n'est jamais envoyé : seulement des métadonnées.
    const sent = JSON.stringify(fake.requests.filter(r => r.path === '/api/chat').map(r => r.body))
    expect(sent).toContain('/login')
    expect(sent).not.toContain('app.py')
  })

  it('application LLM (inventaire K7) : garak et scénarios gardés', async () => {
    const { scanId } = await scanWith(beta, RECORDED)
    await pool.query(`INSERT INTO agent_inventories (scan_id, project_id, module_version, frameworks, inventory) VALUES ($1, $2, '1.0.0', '{langgraph}', '{}')`, [scanId, beta])
    await enqueueAfterVerdict(pool, { scanId, projectId: beta, scansDir })
    await drain()
    const v = await surfaceView(pool, beta, 'en')
    expect(v.surface!.data.llm_hint).toBe(true)
    expect(v.ai.output!.profile.modules).toContain('garak')
    expect(v.ai.output!.scenarios.length).toBeGreaterThan(0)
  })

  it('projet « aucun envoi à l\'IA » : cartographie seule, aucune tâche, même à la demande', async () => {
    const before = fake.requests.length
    const { scanId } = await scanWith(hidden, RECORDED)
    await enqueueAfterVerdict(pool, { scanId, projectId: hidden, scansDir })
    const rows = await surfaces(hidden)
    expect(rows).toHaveLength(1)
    expect(await requestProposals(pool, hidden, rows[0]!.id, { interactive: true })).toBeNull()
    await drain()
    expect(fake.requests.slice(before).filter(r => r.path === '/api/chat')).toHaveLength(0)
    expect((await surfaceView(pool, hidden, 'fr')).ai).toMatchObject({ opt_out: true, status: 'none', output: null })
  })

  it('cloisonnement : la cartographie d\'un projet n\'est jamais lue pour un autre', async () => {
    const a = (await surfaces(alpha))[0]!.id
    expect(await requestProposals(pool, beta, a)).toBeNull()
    expect(await requestProposals(pool, beta, 'pas-un-uuid')).toBeNull()
    // Même déposée à la main, la tâche ne lit rien hors de son projet.
    const t = await enqueueAiTask(pool, { kind: 'map-surface', subjectType: 'surface', subjectId: a, projectId: beta, priority: 50 })
    await drain()
    const row = await pool.query<{ status: string }>('SELECT status FROM ai_tasks WHERE id = $1', [t])
    expect(row.rows[0]!.status).not.toBe('done')
    expect((await surfaceView(pool, beta, 'fr')).surface?.id).not.toBe(a)
  })

  it('sortie modifiée en base : jamais affichée à moitié', async () => {
    await pool.query(`UPDATE ai_tasks SET output = '{"summary": 3}' WHERE kind = 'map-surface' AND project_id = $1 AND status = 'done'`, [alpha])
    const v = await surfaceView(pool, alpha, 'fr')
    expect(v.ai).toMatchObject({ status: 'error', output: null })
  })

  it('rôle scanoria-ai : la tâche map-surface tourne avec ses seuls droits', async () => {
    fake.models[0]!.digest = '8'.repeat(64)
    const sql = readFileSync(GRANTS, 'utf8').replace(/^\\set .*$/m, '')
    await pool.query(sql)
    await pool.query(`UPDATE ai_tasks SET finished_at = now() - interval '7 hours' WHERE kind = 'probe'`)
    const { scanId, commit } = await scanWith(alpha, RECORDED)
    const built = (await buildAttackSurface(pool, alpha, commit, { scansDir, scanId }))!
    expect(built.created).toBe(true)
    const client = await pool.connect()
    try {
      await client.query('SET ROLE "scanoria-ai"')
      const svc = makeService(client)
      await svc.ensureFreshProbe()
      await drain(svc)
    }
    finally {
      await client.query('RESET ROLE').catch(() => {})
      client.release()
    }
    const t = await pool.query<{ status: string, error: string | null }>('SELECT status, error FROM ai_tasks WHERE id = $1', [built.ai_task_id])
    expect(t.rows[0]!.status, String(t.rows[0]!.error)).toBe('done')
  })
})
