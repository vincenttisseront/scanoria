// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// b50-live : recette éphémère et DAST avant production (0.10, J14) contre un
// VRAI Forgejo (API et Actions) et un vrai PostgreSQL :
//   - release favorable : workflow_dispatch de la CD de RECETTE seulement
//     (recette.yml), avec les entrées Scanoria ; aucune CD de production ;
//   - URL rapportée hors modèle refusée, conforme acceptée : cible DAST
//     éphémère créée par le chantier A (attestant = administrateur déclarant,
//     demande resolve-dast-target déposée) ;
//   - adresses épinglées (simulées) puis DAST passif déposé ; DAST favorable,
//     rapport signé : workflow_dispatch de PRODUCTION (deploy.yml), une fois ;
//   - release suivante, DAST défavorable : la production échoue net
//     (E_DEPLOY_RECETTE), aucun workflow_dispatch de deploy.yml de plus.
// Ignoré sans SCANORIA_RECETTE_FORGEJO_URL (lancé seulement par b50-live).

import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { createHttpsTransport, setForgeTransport } from '../../server/forges/http'
import { setConsoleUrl } from '../../server/forges/context'
import { createForge } from '../../server/projects/forges'
import { createTarget, getTarget } from '../../server/deploy/targets'
import { deployPass } from '../../server/deploy/engine'
import { listDeployments } from '../../server/deploy/runs'
import { advanceRecette, createEphemeralTarget, declareRecettePolicy, setRecetteDeps } from '../../server/deploy/recette'
import { recetteDepsFromDast } from '../../server/deploy/recette-deps'
import { recetteSection } from '../../server/deploy/recette-report'

const FORGEJO = process.env.SCANORIA_RECETTE_FORGEJO_URL ?? ''

describe.skipIf(!FORGEJO)('b50-live : recette éphémère contre un vrai Forgejo', () => {
  type Json = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any -- réponses de l'API Forgejo lues librement
  const tokens = JSON.parse(readFileSync(process.env.SCANORIA_RECETTE_TOKENS ?? '/dev/null', 'utf8') || '{}') as Record<'admin' | 'bot', string>
  const ca = readFileSync(process.env.SCANORIA_RECETTE_CA ?? '/dev/null', 'utf8')
  const forgeHttps = createHttpsTransport({ ca, refuseAddress: () => false })
  let db: TestDatabase
  let dir: string
  let projectId: string
  let adminId: number

  async function fj(token: string, method: string, path: string, body?: unknown): Promise<Json | null> {
    const res = await forgeHttps(`${FORGEJO}/api/v1${path}`, {
      method,
      headers: { 'authorization': `token ${token}`, 'content-type': 'application/json', 'accept': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const text = await res.text()
    if (!res.ok && res.status !== 404) throw new Error(`Forgejo ${method} ${path} : HTTP ${res.status} ${text.slice(0, 300)}`)
    return res.status === 404 ? null : text ? JSON.parse(text) as Json : {}
  }

  async function release(tag: string): Promise<string> {
    const sha = (await fj(tokens.admin, 'GET', '/repos/equipe/app/branches/main'))!.commit.id as string
    if (!await fj(tokens.admin, 'GET', `/repos/equipe/app/tags/${tag}`)) await fj(tokens.admin, 'POST', '/repos/equipe/app/tags', { tag_name: tag, target: sha })
    const id = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, finished_at)
       SELECT id, COALESCE((SELECT max(number) FROM scans WHERE project_id = $1), 0) + 1, 'release', 90, $2, $3, profile_id, gate_id, 'done', 'passed', now()
         FROM projects WHERE id = $1 RETURNING id::text`, [projectId, `refs/tags/${tag}`, sha])).rows[0]!.id
    await db.pool.query(`INSERT INTO release_candidates (project_id, tag, commit_sha, source, scan_id) VALUES ($1, $2, $3, 'pull', $4)`, [projectId, tag, sha, id])
    return id
  }
  async function signReport(scanId: string) {
    await db.pool.query(
      `INSERT INTO release_reports (scan_id, project_id, tag, commit_sha, report, report_sha256, status, signature, key_fingerprint, signed_at)
       SELECT s.id, s.project_id, rc.tag, s.commit_sha, '{}'::jsonb, $2, 'signed', $3, $4, now() FROM scans s JOIN release_candidates rc ON rc.scan_id = s.id WHERE s.id = $1`,
      [scanId, createHash('sha256').update(scanId).digest('hex'), `${'A'.repeat(86)}==`, 'f'.repeat(64)])
  }
  const cdTriggers = async () => (await db.pool.query<{ details: { environment?: string, workflow?: string } }>(
    `SELECT details FROM audit_log WHERE action = 'deploy.cd.trigger' ORDER BY id`)).rows.map(r => r.details)
  const byEnv = async (scanId: string, env: string) => (await listDeployments(db.pool, { scanId })).find(d => d.environment === env)

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = await mkdtemp(join(tmpdir(), 'scanoria-b50-'))
    for (const d of ['incoming', 'tmp']) await mkdir(join(dir, 'requests', d), { recursive: true })
    process.env.NUXT_SECRET_KEY_FILE = join(dir, 'secret.key')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(dir, 'requests'), NUXT_UPLOADS_DIR: join(dir, 'uploads'),
      NUXT_CATALOG_INDEX_FILE: join(dir, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(dir, 'absent-state.json'),
    }))
    setForgeTransport(forgeHttps)
    setConsoleUrl('https://analyse.exemple.test')
    adminId = Number((await createUser(db.pool, { username: 'admin-b50', role: 'admin', password: randomBytes(12).toString('hex') })).id)

    await fj(tokens.admin, 'POST', '/orgs', { username: 'equipe', visibility: 'private' })
    await fj(tokens.admin, 'POST', '/orgs/equipe/repos', { name: 'app', auto_init: true, default_branch: 'main', private: true })
    await fj(tokens.admin, 'PUT', '/repos/equipe/app/collaborators/scanoria-bot', { permission: 'write' })
    const workflow = (job: string) => [
      'on:',
      '  workflow_dispatch:',
      '    inputs:',
      '      scanoria_report: { required: true, type: string }',
      '      scanoria_commit: { required: true, type: string }',
      '      scanoria_tag: { required: false, type: string }',
      'jobs:',
      `  ${job}:`,
      '    runs-on: docker',
      '    steps:',
      '      - run: echo "$SCANORIA_COMMIT"',
      '        env:',
      '          SCANORIA_COMMIT: ${{ inputs.scanoria_commit }}',
      '',
    ].join('\n')
    for (const [file, job] of [['recette.yml', 'recette'], ['deploy.yml', 'deploy']] as const) {
      await fj(tokens.admin, 'POST', `/repos/equipe/app/contents/.forgejo/workflows/${file}`, { content: Buffer.from(workflow(job)).toString('base64'), message: job, branch: 'main' })
    }
    const forge = await createForge(db.pool, { kind: 'forgejo', name: 'Forgejo', base_url: FORGEJO, token: tokens.bot, discovery: false }, { type: 'system' })
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, forge_id, repo_full_name)
       VALUES ('app', 'App', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $1, 'equipe/app')
       RETURNING id::text`, [forge.forge.id])).rows[0]!.id
    const actor = { type: 'user' as const, userId: adminId, username: 'admin-b50' }
    const inputs = ['scanoria_report', 'scanoria_commit', 'scanoria_tag']
    const recette = await createTarget(db.pool, projectId, { kind: 'cd-trigger', environment: 'recette', on_trigger: 'release', enabled: true, config: { provider: 'forge', workflow: 'recette.yml', inputs } } as never, actor)
    await createTarget(db.pool, projectId, { kind: 'cd-trigger', environment: 'production', on_trigger: 'release', enabled: true, config: { provider: 'forge', workflow: 'deploy.yml', inputs } } as never, actor)
    await declareRecettePolicy(db.pool, (await getTarget(db.pool, recette.id))!, {
      url_pattern: 'https://*.recette.exemple.test', owner: 'Équipe recette', attestation: 'Recette autorisée par la responsable sécurité (b50-live)', ttl_minutes: 60,
    }, actor)
    // Cible créée par le vrai chantier A ; analyse DAST simulée (aucun module DAST dans la CI).
    const real = recetteDepsFromDast()
    setRecetteDeps({
      createTarget: real.createTarget,
      async enqueueDast(input) {
        const r = await db.pool.query<{ id: string }>(
          `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, dast_target_id, dast_mode)
           SELECT id, (SELECT max(number) FROM scans WHERE project_id = $1) + 1, 'dast', 40, $2, $3, profile_id, gate_id, 'queued', $4, 'passive'
             FROM projects WHERE id = $1 RETURNING id::text`, [input.projectId, input.ref, input.commit, input.targetId])
        return { scanId: r.rows[0]!.id }
      },
    })
  }, 120_000)

  afterAll(async () => {
    setRecetteDeps(null)
    setConsoleUrl()
    setForgeTransport()
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('1. release favorable : recette, cible éphémère, DAST favorable, puis production une fois', async () => {
    const s = await release('v1.0.0')
    await deployPass(db.pool)
    const rec = (await byEnv(s, 'recette'))!
    expect(`${rec.status} ${rec.error ?? ''}`).toMatch(/^(running|succeeded) /)
    expect(await byEnv(s, 'production')).toBeUndefined()
    let triggers = await cdTriggers()
    expect(triggers).toHaveLength(1)
    if (rec.external_id) expect(await fj(tokens.admin, 'GET', `/repos/equipe/app/actions/runs/${rec.external_id}`)).not.toBeNull()

    const system = { type: 'system' as const, username: 'system' }
    await expect(createEphemeralTarget(db.pool, rec.id, { url: 'https://pr-1.recette.exemple.test.attaquant.exemple' }, system)).rejects.toMatchObject({ data: { code: 'E_RECETTE_URL' } })
    const t = await createEphemeralTarget(db.pool, rec.id, { url: 'https://pr-1.recette.exemple.test' }, system)
    const row = (await db.pool.query<{ created_via: string, kind: string, mode: string, attested_by: string }>('SELECT created_via, kind, mode, attested_by FROM dast_targets WHERE id = $1', [t.target_id])).rows[0]!
    expect(row).toMatchObject({ created_via: 'recette', kind: 'ephemeral', mode: 'passive', attested_by: String(adminId) })
    expect((await db.pool.query(`SELECT 1 FROM helper_requests WHERE type = 'resolve-dast-target'`)).rowCount).toBe(1)

    await db.pool.query(`UPDATE dast_targets SET addresses = '{192.0.2.10}' WHERE id = $1`, [t.target_id])
    await deployPass(db.pool)
    const dast = (await advanceRecette(db.pool, s)).dast_scan_id!
    expect(dast).toBeTruthy()
    await db.pool.query(`UPDATE scans SET status = 'done', verdict = 'passed', finished_at = now() WHERE id = $1`, [dast])
    await deployPass(db.pool)
    expect((await recetteSection(db.pool, s))?.state).toBe('passed')
    expect(await byEnv(s, 'production')).toBeUndefined()
    await signReport(s)
    await deployPass(db.pool)
    const prod = (await byEnv(s, 'production'))!
    expect(`${prod.status} ${prod.error ?? ''}`).toMatch(/^(running|succeeded) /)
    triggers = await cdTriggers()
    expect(triggers).toHaveLength(2)
    await deployPass(db.pool)
    expect(await cdTriggers()).toHaveLength(2)
    if (prod.external_id) expect(await fj(tokens.admin, 'GET', `/repos/equipe/app/actions/runs/${prod.external_id}`)).not.toBeNull()
  }, 120_000)

  it('2. release suivante, DAST défavorable : production arrêtée net, aucune CD de production', async () => {
    const s = await release('v1.0.1')
    await deployPass(db.pool)
    const rec = (await byEnv(s, 'recette'))!
    const before = (await cdTriggers()).length
    const t = await createEphemeralTarget(db.pool, rec.id, { url: 'https://pr-2.recette.exemple.test' }, { type: 'system', username: 'system' })
    await db.pool.query(`UPDATE dast_targets SET addresses = '{192.0.2.10}' WHERE id = $1`, [t.target_id])
    await deployPass(db.pool)
    const dast = (await advanceRecette(db.pool, s)).dast_scan_id!
    await db.pool.query(`UPDATE scans SET status = 'done', verdict = 'failed', finished_at = now() WHERE id = $1`, [dast])
    await deployPass(db.pool)
    expect(await recetteSection(db.pool, s)).toMatchObject({ state: 'failed', reason: 'dast-failed' })
    await signReport(s)
    await deployPass(db.pool)
    expect(await byEnv(s, 'production')).toMatchObject({ status: 'failed', error: 'E_DEPLOY_RECETTE dast-failed' })
    expect(await cdTriggers()).toHaveLength(before)
  }, 120_000)
})
