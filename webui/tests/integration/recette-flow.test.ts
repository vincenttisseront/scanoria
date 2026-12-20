// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 54 (0.10, chantier E, J14) contre PostgreSQL et une fausse forge
// Forgejo : politique de recette déclarée par un administrateur humain
// seulement ; CD de recette avant la signature du rapport ; cible éphémère
// créée seulement pour une URL conforme au modèle ; DAST passif une fois les
// adresses épinglées ; production seulement sur DAST favorable, arrêt net
// sinon (G13) ; échéance, délai maximal, cloisonnement entre projets.

import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeToken } from '../helpers/fake-forge'
import { loadConfig, setConfig } from '../../server/utils/config'
import { encryptSecret } from '../../server/utils/secrets'
import { hashPassword } from '../../server/utils/password'
import { setForgeRetryDelays, setForgeTransport } from '../../server/forges/http'
import { setConsoleUrl } from '../../server/forges/context'
import { deployPass } from '../../server/deploy/engine'
import { createTarget, getTarget, updateTarget } from '../../server/deploy/targets'
import { listDeployments } from '../../server/deploy/runs'
import { projectChain } from '../../server/deploy/chain'
import {
  advanceRecette, createEphemeralTarget, declareRecettePolicy, expireEphemeralTargets, policyOf, recetteRunFor,
  releaseRecette, removeRecettePolicy, setRecetteDeps, RECETTE_TIMEOUT_MS, type DastScanInput, type EphemeralTargetInput,
} from '../../server/deploy/recette'
import { recetteSection } from '../../server/deploy/recette-report'
import { EnqueueScanError } from '../../server/scans/enqueue'
import { gateState } from '../../server/release/gate'

const FORGE = 'forge.exemple.test'
const CONSOLE = 'https://analyse.exemple.test'
const PATTERN = 'https://*.recette.exemple.test'

function fakeForgejo() {
  const dispatches: { workflow: string, body: unknown }[] = []
  const runs = new Map<number, { status: string, conclusion: string }>()
  let next = 100
  const json = (status: number, data: unknown) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } })
  const handler = async (url: string, init: RequestInit): Promise<Response> => {
    const u = new URL(url)
    const p = u.pathname.replace('/api/v1/repos/', '')
    let m = /^equipe\/app\/actions\/workflows\/([a-z-]+\.yml)\/dispatches$/.exec(p)
    if (m) {
      const id = next++
      const raw = typeof init.body === 'string' ? init.body : init.body instanceof Uint8Array ? Buffer.from(init.body).toString('utf8') : 'null'
      dispatches.push({ workflow: m[1]!, body: JSON.parse(raw) as unknown })
      runs.set(id, { status: 'running', conclusion: '' })
      return json(201, { id, html_url: `https://${FORGE}/equipe/app/actions/runs/${id}` })
    }
    m = /^equipe\/app\/actions\/runs\/(\d+)$/.exec(p)
    if (m) {
      const r = runs.get(Number(m[1]))
      return r ? json(200, { ...r, html_url: `https://${FORGE}/equipe/app/actions/runs/${m[1]}` }) : json(404, {})
    }
    return json(404, {})
  }
  return { dispatches, runs, handler }
}

describe.skipIf(!DATABASE_URL)('recette éphémère et DAST avant production (J14, PostgreSQL)', () => {
  let db: TestDatabase
  let dir: string
  let forge: ReturnType<typeof fakeForgejo>
  let projectId: string
  let otherProjectId: string
  let adminId: number
  let admin2Id: number
  let agentId: number
  let operatorId: number
  let recetteTargetId: string
  let prodTargetId: string
  const created: EphemeralTargetInput[] = []
  const enqueued: DastScanInput[] = []
  let enqueueFails = false
  const actor = (userId: number, username = 'admin') => ({ type: 'user' as const, userId, username })
  const auditCount = async (action: string, outcome = 'success') =>
    Number((await db.pool.query<{ n: string }>('SELECT count(*) AS n FROM audit_log WHERE action = $1 AND outcome = $2', [action, outcome])).rows[0]!.n)

  let releaseSeq = 0
  async function releaseScan(project = projectId): Promise<string> {
    const sha = randomBytes(20).toString('hex')
    // Numéro unique dans le fichier : un tirage sur 16 bits se répétait parfois (clé project_id, tag).
    const tag = `v1.${++releaseSeq}.0`
    const r = await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, finished_at)
       SELECT id, COALESCE((SELECT max(number) FROM scans WHERE project_id = $1), 0) + 1, 'release', 50, $2, $3, profile_id, gate_id, 'done', 'passed', now()
         FROM projects WHERE id = $1 RETURNING id::text`, [project, `refs/tags/${tag}`, sha])
    const id = r.rows[0]!.id
    await db.pool.query(`INSERT INTO release_candidates (project_id, tag, commit_sha, source, scan_id) VALUES ($1, $2, $3, 'pull', $4)`, [project, tag, sha, id])
    return id
  }
  async function signReport(scanId: string) {
    await db.pool.query(
      `INSERT INTO release_reports (scan_id, project_id, tag, commit_sha, report, report_sha256, status, signature, key_fingerprint, signed_at)
       SELECT s.id, s.project_id, rc.tag, s.commit_sha, '{}'::jsonb, $2, 'signed', $3, $4, now()
         FROM scans s JOIN release_candidates rc ON rc.scan_id = s.id WHERE s.id = $1`,
      [scanId, 'c'.repeat(64), `${'A'.repeat(86)}==`, 'f'.repeat(64)])
  }
  const runsOf = async (scanId: string) => listDeployments(db.pool, { scanId })
  const recetteRun = async (scanId: string) => (await runsOf(scanId)).find(d => d.environment === 'recette')!
  const prodRun = async (scanId: string) => (await runsOf(scanId)).find(d => d.environment === 'production')
  const finishCd = (status: 'success' | 'failure') => {
    for (const r of forge.runs.values()) if (r.status === 'running') Object.assign(r, { status: 'completed', conclusion: status })
  }
  const pin = (targetId: string) => db.pool.query(`UPDATE dast_targets SET addresses = '{192.0.2.10}' WHERE id = $1`, [targetId])
  const finishDast = (dastScanId: string, verdict: string, status = 'done') =>
    db.pool.query(`UPDATE scans SET status = $2, verdict = $3, finished_at = now() WHERE id = $1`, [dastScanId, status, verdict])

  beforeAll(async () => {
    db = await createTestDatabase()
    dir = await mkdtemp(join(tmpdir(), 'scanoria-recette-'))
    process.env.NUXT_SECRET_KEY_FILE = join(dir, 'secret.key')
    await mkdir(join(dir, 'tmp'))
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: dir, NUXT_UPLOADS_DIR: join(dir, 'uploads'),
      NUXT_CATALOG_INDEX_FILE: join(dir, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(dir, 'absent-state.json'),
      NUXT_STATE_FILE: join(dir, 'absent-photo.json'), NUXT_OFFLINE_STATUS_FILE: join(dir, 'absent-offline.json'),
    }))
    setConsoleUrl(CONSOLE)
    setForgeRetryDelays([1, 1])
    forge = fakeForgejo()
    setForgeTransport(forge.handler)
    const cred = await encryptSecret(db.pool, { kind: 'token', value: fakeToken() })
    const f = await db.pool.query<{ id: string }>(`INSERT INTO forges (kind, name, base_url, credential_id) VALUES ('forgejo', 'Forge', $1, $2) RETURNING id::text`, [`https://${FORGE}`, cred])
    const project = async (slug: string) => (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, forge_id, repo_full_name)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $2, $3)
       RETURNING id::text`, [slug, f.rows[0]!.id, `equipe/${slug}`])).rows[0]!.id
    projectId = await project('app')
    otherProjectId = await project('autre')
    const hash = await hashPassword('x-long-password-for-tests')
    const user = async (username: string, role: string, kind = 'human') =>
      Number((await db.pool.query<{ id: string }>(`INSERT INTO users (username, role, kind, password_hash) VALUES ($1, $2, $3, $4) RETURNING id`, [username, role, kind, hash])).rows[0]!.id)
    adminId = await user('admin', 'admin')
    admin2Id = await user('admin2', 'admin')
    agentId = await user('agent-ci', 'admin', 'agent')
    operatorId = await user('ops', 'operator')
    const cd = (environment: string, workflow: string) => createTarget(db.pool, projectId, {
      kind: 'cd-trigger', environment, on_trigger: 'release', enabled: true,
      config: { provider: 'forge', workflow, inputs: ['scanoria_report', 'scanoria_commit'] },
    } as never, actor(adminId))
    recetteTargetId = (await cd('recette', 'recette.yml')).id
    prodTargetId = (await cd('production', 'deploy.yml')).id
    setRecetteDeps({
      async createTarget(q, input) {
        created.push(input)
        const r = await q.query<{ id: string }>(
          `INSERT INTO dast_targets (name, url, owner, attestation, attested_by, kind, expires_at, project_id, deployment_id, created_via)
           VALUES ($1, $2, $3, $4, $5, 'ephemeral', $6, $7, $8, 'recette') RETURNING id::text`,
          [input.name, input.url, input.owner, input.attestation, input.attestedBy, input.expiresAt, input.projectId, input.deploymentId])
        return { target: { id: r.rows[0]!.id } }
      },
      async enqueueDast(input) {
        if (enqueueFails) throw new EnqueueScanError('E_SCAN_DAST' as never, 'target-unresolved')
        enqueued.push(input)
        const r = await db.pool.query<{ id: string }>(
          `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, dast_target_id, dast_mode)
           SELECT id, (SELECT max(number) FROM scans WHERE project_id = $1) + 1, 'dast', 40, $2, $3, profile_id, gate_id, 'queued', $4, 'passive'
             FROM projects WHERE id = $1 RETURNING id::text`, [input.projectId, input.ref, input.commit, input.targetId])
        return { scanId: r.rows[0]!.id }
      },
    })
  })

  afterAll(async () => {
    setRecetteDeps(null)
    setConsoleUrl()
    setForgeRetryDelays()
    setForgeTransport()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('politique : administrateur humain seulement, CD de release seulement, tracée', async () => {
    const target = (await getTarget(db.pool, recetteTargetId))!
    const input = { url_pattern: PATTERN, owner: 'Équipe recette', attestation: 'Autorisé par la responsable sécurité', ttl_minutes: 60 }
    await expect(declareRecettePolicy(db.pool, target, input, actor(agentId, 'agent-ci'))).rejects.toMatchObject({ data: { code: 'E_NOT_HUMAN' } })
    await expect(declareRecettePolicy(db.pool, target, input, { type: 'system', username: 'system' } as never)).rejects.toMatchObject({ data: { code: 'E_NOT_HUMAN' } })
    await expect(declareRecettePolicy(db.pool, target, input, actor(operatorId, 'ops'))).rejects.toMatchObject({ data: { code: 'E_FORBIDDEN' } })
    const branch = await createTarget(db.pool, otherProjectId, {
      kind: 'cd-trigger', environment: 'dev', on_trigger: 'branch', enabled: true, config: { provider: 'forge', workflow: 'dev.yml', branch: 'main' },
    } as never, actor(adminId))
    await expect(declareRecettePolicy(db.pool, (await getTarget(db.pool, branch.id))!, input, actor(adminId))).rejects.toMatchObject({ data: { code: 'E_RECETTE_POLICY' } })
    const policy = await declareRecettePolicy(db.pool, target, input, actor(adminId))
    expect(policy).toMatchObject({ url_pattern: PATTERN, declared_by: adminId, ttl_minutes: 60 })
    expect(await auditCount('deploy.recette.declare')).toBe(1)
    const audit = await db.pool.query<{ details: Record<string, unknown> }>(`SELECT details FROM audit_log WHERE action = 'deploy.recette.declare'`)
    expect(JSON.stringify(audit.rows[0]!.details)).not.toContain('responsable sécurité')
  })

  it('la politique ne s\'écrit pas par la mise à jour ordinaire de la cible', async () => {
    const target = (await getTarget(db.pool, recetteTargetId))!
    await updateTarget(db.pool, target, { config: { provider: 'forge', workflow: 'recette.yml', inputs: ['scanoria_report'], recette: { url_pattern: 'https://*.attaquant.exemple.test' } } } as never, actor(adminId))
    expect(policyOf((await getTarget(db.pool, recetteTargetId))!.config)?.url_pattern).toBe(PATTERN)
  })

  it('chaîne favorable : recette, URL, cible éphémère, DAST passif, puis production', async () => {
    const s = await releaseScan()
    await deployPass(db.pool)
    // Recette déclenchée avant tout rapport signé ; la production n'existe pas encore.
    expect(await recetteRun(s)).toMatchObject({ status: 'running' })
    expect(await prodRun(s)).toBeUndefined()
    expect(forge.dispatches.map(d => d.workflow)).toEqual(['recette.yml'])
    expect((await recetteSection(db.pool, s))?.state).toBe('pending')

    finishCd('success')
    await deployPass(db.pool)
    expect((await recetteRun(s)).status).toBe('succeeded')
    expect((await advanceRecette(db.pool, s)).state).toBe('pending')

    // URL rapportée par la CD : hors modèle refusée et tracée, conforme acceptée, idempotente.
    const dep = (await recetteRun(s)).id
    const ci = { type: 'system' as const, username: 'token:ci' }
    await expect(createEphemeralTarget(db.pool, dep, { url: 'https://pr-1.recette.exemple.test.attaquant.test' }, ci)).rejects.toMatchObject({ data: { code: 'E_RECETTE_URL' } })
    expect(await auditCount('deploy.recette.url', 'failure')).toBe(1)
    const t = await createEphemeralTarget(db.pool, dep, { url: 'https://pr-1.recette.exemple.test/' }, ci)
    expect(t).toMatchObject({ created: true, url: 'https://pr-1.recette.exemple.test/' })
    expect(created[0]).toMatchObject({ kind: 'ephemeral', createdVia: 'recette', attestedBy: adminId, projectId, deploymentId: dep })
    expect(created[0]!.expiresAt.getTime() - Date.now()).toBeGreaterThan(55 * 60_000)
    expect(await createEphemeralTarget(db.pool, dep, { url: 'https://pr-1.recette.exemple.test/' }, ci)).toMatchObject({ created: false, target_id: t.target_id })
    await expect(createEphemeralTarget(db.pool, dep, { url: 'https://pr-2.recette.exemple.test/' }, ci)).rejects.toMatchObject({ data: { code: 'E_RECETTE_STATE' } })

    // Cloisonnement : l'analyse n'est jamais retrouvée par un autre projet.
    expect(await recetteRunFor(db.pool, otherProjectId, s)).toBeNull()
    expect((await recetteRunFor(db.pool, projectId, s))?.deployment_id).toBe(dep)

    // Adresses pas encore épinglées : rien ne part ; épinglées : DAST passif déposé une fois.
    await deployPass(db.pool)
    expect(enqueued).toHaveLength(0)
    await pin(t.target_id)
    await deployPass(db.pool)
    await deployPass(db.pool)
    expect(enqueued).toEqual([expect.objectContaining({ projectId, targetId: t.target_id, mode: 'passive' })])
    const dast = (await advanceRecette(db.pool, s)).dast_scan_id!
    expect(dast).toBeTruthy()
    expect(await prodRun(s)).toBeUndefined()

    await finishDast(dast, 'passed')
    await deployPass(db.pool)
    const sec = (await recetteSection(db.pool, s))!
    expect(sec).toMatchObject({ state: 'passed', reason: null, environment: 'recette', target: { url: 'https://pr-1.recette.exemple.test/', mode: 'passive', kind: 'ephemeral' } })
    expect(sec.policy).toMatchObject({ url_pattern: PATTERN, declared_by: 'admin', owner: 'Équipe recette' })
    expect(sec.policy!.attestation_sha256).toMatch(/^[0-9a-f]{64}$/)
    expect(JSON.stringify(sec)).not.toContain('responsable sécurité')
    expect(sec.dast).toMatchObject({ scan_id: dast, status: 'done', verdict: 'passed' })
    expect(await auditCount('deploy.recette.outcome')).toBe(1)

    // Rapport signé (tick de release) : la production part.
    await signReport(s)
    await deployPass(db.pool)
    expect(await prodRun(s)).toMatchObject({ status: 'running' })
    expect(forge.dispatches.map(d => d.workflow)).toEqual(['recette.yml', 'deploy.yml'])
    const chain = await projectChain(db.pool, projectId)
    expect(chain.releases.find(r => r.scan_id === s)?.recette?.state).toBe('passed')

    // Fin signalée par la CD : la cible expire, l'issue enregistrée reste.
    expect(await releaseRecette(db.pool, dep, ci)).toBe(1)
    expect((await db.pool.query(`SELECT state FROM dast_targets WHERE id = $1`, [t.target_id])).rows[0]).toEqual({ state: 'expired' })
    expect((await recetteSection(db.pool, s))?.state).toBe('passed')
    finishCd('success')
    await deployPass(db.pool)
  })

  it('DAST défavorable : la production échoue net avec E_DEPLOY_RECETTE', async () => {
    const s = await releaseScan()
    await deployPass(db.pool)
    finishCd('success')
    await deployPass(db.pool)
    const t = await createEphemeralTarget(db.pool, (await recetteRun(s)).id, { url: 'https://pr-3.recette.exemple.test/' }, { type: 'system', username: 'system' })
    await pin(t.target_id)
    await deployPass(db.pool)
    const dast = (await advanceRecette(db.pool, s)).dast_scan_id!
    await finishDast(dast, 'failed')
    await deployPass(db.pool)
    expect(await recetteSection(db.pool, s)).toMatchObject({ state: 'failed', reason: 'dast-failed' })
    await signReport(s)
    const before = forge.dispatches.length
    await deployPass(db.pool)
    expect(await prodRun(s)).toMatchObject({ status: 'failed', error: 'E_DEPLOY_RECETTE dast-failed' })
    expect(forge.dispatches).toHaveLength(before)
    expect(await auditCount('deploy.recette.blocked', 'failure')).toBeGreaterThanOrEqual(1)
  })

  it('non concluant, erreur, CD en échec, URL jamais rapportée, délai, DAST indisponible : défavorable', async () => {
    const step = async (fn: (s: string) => Promise<void>) => {
      const s = await releaseScan()
      await deployPass(db.pool)
      await fn(s)
      return (await advanceRecette(db.pool, s)).reason
    }
    const withTarget = async (s: string, url: string) => {
      finishCd('success')
      await deployPass(db.pool)
      const t = await createEphemeralTarget(db.pool, (await recetteRun(s)).id, { url }, { type: 'system', username: 'system' })
      return t.target_id
    }
    expect(await step(async (s) => {
      await pin(await withTarget(s, 'https://pr-4.recette.exemple.test/'))
      await deployPass(db.pool)
      await finishDast((await advanceRecette(db.pool, s)).dast_scan_id!, 'inconclusive')
    })).toBe('dast-inconclusive')
    expect(await step(async (s) => {
      await pin(await withTarget(s, 'https://pr-5.recette.exemple.test/'))
      await deployPass(db.pool)
      await finishDast((await advanceRecette(db.pool, s)).dast_scan_id!, 'failed', 'error')
    })).toBe('dast-error')
    expect(await step(async () => {
      finishCd('failure')
      await deployPass(db.pool)
    })).toBe('cd-failed')
    expect(await step(async (s) => {
      finishCd('success')
      await deployPass(db.pool)
      await db.pool.query(`UPDATE deployments SET finished_at = now() - interval '31 minutes' WHERE id = $1`, [(await recetteRun(s)).id])
    })).toBe('url-missing')
    expect(await step(async (s) => {
      await withTarget(s, 'https://pr-6.recette.exemple.test/')
      await db.pool.query(`UPDATE dast_targets SET created_at = now() - interval '11 minutes' WHERE deployment_id = $1`, [(await recetteRun(s)).id])
    })).toBe('target-unresolved')
    expect(await step(async (s) => {
      enqueueFails = true
      await pin(await withTarget(s, 'https://pr-7.recette.exemple.test/'))
      await deployPass(db.pool)
      enqueueFails = false
    })).toBe('dast-unavailable')
    expect(await step(async (s) => {
      await withTarget(s, 'https://pr-8.recette.exemple.test/')
      await db.pool.query(`UPDATE dast_targets SET state = 'suspended' WHERE deployment_id = $1`, [(await recetteRun(s)).id])
    })).toBe('target-suspended')
    // Délai maximal : défavorable quoi qu'il reste à attendre, une seule issue enregistrée.
    const s = await releaseScan()
    await deployPass(db.pool)
    expect((await advanceRecette(db.pool, s, Date.now() + RECETTE_TIMEOUT_MS + 60_000)).reason).toBe('timeout')
    expect((await advanceRecette(db.pool, s)).reason).toBe('timeout')
    finishCd('success')
    await deployPass(db.pool)
  })

  it('cible de recette désactivée : la porte reste fermée (cd-refused), la production échoue', async () => {
    await db.pool.query('UPDATE deploy_targets SET enabled = false WHERE id = $1', [recetteTargetId])
    try {
      const s = await releaseScan()
      await deployPass(db.pool)
      expect(await recetteRun(s)).toMatchObject({ status: 'refused' })
      expect(await advanceRecette(db.pool, s)).toMatchObject({ state: 'failed', reason: 'cd-refused' })
      await signReport(s)
      await deployPass(db.pool)
      expect(await prodRun(s)).toMatchObject({ status: 'failed', error: 'E_DEPLOY_RECETTE cd-refused' })
      expect(gateState({ tag: 'v1', verdict: 'passed', verdict_details: null, scan_status: 'done', report_status: 'signed', recette_state: 'failed' }, 'fr').state).toBe('failure')
    }
    finally {
      await db.pool.query('UPDATE deploy_targets SET enabled = true WHERE id = $1', [recetteTargetId])
    }
  })

  it('production attendue même si la recette n\'a pas encore d\'exécution (worker arrêté)', async () => {
    const s = await releaseScan()
    await db.pool.query(`UPDATE scans SET finished_at = now() - interval '90 minutes' WHERE id = $1`, [s])
    await deployPass(db.pool)
    expect(await prodRun(s)).toBeUndefined()
    finishCd('success')
    await deployPass(db.pool)
  })

  it('DAST favorable mais terminé après le délai : défavorable (timeout)', async () => {
    const s = await releaseScan()
    await deployPass(db.pool)
    finishCd('success')
    await deployPass(db.pool)
    const t = await createEphemeralTarget(db.pool, (await recetteRun(s)).id, { url: 'https://pr-9.recette.exemple.test/' }, { type: 'system', username: 'system' })
    await pin(t.target_id)
    const dast = (await advanceRecette(db.pool, s)).dast_scan_id!
    await db.pool.query(`UPDATE scans SET finished_at = now() - interval '9 hours' WHERE id = $1`, [s])
    await finishDast(dast, 'passed')
    expect(await advanceRecette(db.pool, s)).toMatchObject({ state: 'failed', reason: 'timeout' })
  })

  it('rapports concurrents de la même URL : une seule cible', async () => {
    const s = await releaseScan()
    await deployPass(db.pool)
    const dep = (await recetteRun(s)).id
    const url = 'https://pr-10.recette.exemple.test/'
    const sys = { type: 'system' as const, username: 'system' }
    const out = await Promise.all([1, 2, 3].map(() => createEphemeralTarget(db.pool, dep, { url }, sys)))
    expect(new Set(out.map(o => o.target_id)).size).toBe(1)
    expect(out.filter(o => o.created)).toHaveLength(1)
    finishCd('success')
    await deployPass(db.pool)
  })

  it('administrateur déclarant désactivé : plus aucune cible créée', async () => {
    const s = await releaseScan()
    await deployPass(db.pool)
    finishCd('success')
    await deployPass(db.pool)
    await db.pool.query('UPDATE users SET is_active = false WHERE id = $1', [adminId])
    await expect(createEphemeralTarget(db.pool, (await recetteRun(s)).id, { url: 'https://pr-9.recette.exemple.test/' }, { type: 'system', username: 'system' }))
      .rejects.toMatchObject({ data: { code: 'E_RECETTE_POLICY' } })
    await db.pool.query('UPDATE users SET is_active = true WHERE id = $1', [adminId])
  })

  it('échéance : la cible éphémère dépassée expire, et seulement elle', async () => {
    const r = await db.pool.query<{ id: string }>(`SELECT id::text FROM dast_targets WHERE state = 'active' ORDER BY created_at LIMIT 2`)
    expect(r.rows.length).toBeGreaterThanOrEqual(1)
    await db.pool.query(`UPDATE dast_targets SET expires_at = now() - interval '1 minute' WHERE id = $1`, [r.rows[0]!.id])
    expect(await expireEphemeralTargets(db.pool)).toBe(1)
    expect((await db.pool.query(`SELECT state FROM dast_targets WHERE id = $1`, [r.rows[0]!.id])).rows[0]).toEqual({ state: 'expired' })
    expect(await expireEphemeralTargets(db.pool)).toBe(0)
  })

  it('verdict ou projet changé : aucune cible créée', async () => {
    const s = await releaseScan()
    await deployPass(db.pool)
    const dep = (await recetteRun(s)).id
    await db.pool.query(`UPDATE projects SET suspended_at = now(), suspended_reason = 'forge-archived' WHERE id = $1`, [projectId])
    await expect(createEphemeralTarget(db.pool, dep, { url: 'https://pr-10.recette.exemple.test/' }, { type: 'system', username: 'system' }))
      .rejects.toMatchObject({ data: { code: 'E_RECETTE_STATE' } })
    await db.pool.query(`UPDATE projects SET suspended_at = NULL, suspended_reason = NULL WHERE id = $1`, [projectId])
    finishCd('success')
    await deployPass(db.pool)
  })

  it('politique retirée : administrateur humain seulement, la CD redevient ordinaire', async () => {
    const target = (await getTarget(db.pool, recetteTargetId))!
    await expect(removeRecettePolicy(db.pool, target, actor(agentId, 'agent-ci'))).rejects.toMatchObject({ data: { code: 'E_NOT_HUMAN' } })
    await removeRecettePolicy(db.pool, target, actor(admin2Id, 'admin2'))
    expect(policyOf((await getTarget(db.pool, recetteTargetId))!.config)).toBeNull()
    expect(await auditCount('deploy.recette.remove')).toBe(1)
    expect(prodTargetId).toBeTruthy()
  })
})
