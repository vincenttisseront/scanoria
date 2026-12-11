// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (E, J14) : recette branchée sur les vraies fonctions du chantier A
// (createDastTarget, enqueueScan avec cible DAST). Cible éphémère créée avec
// l'administrateur déclarant comme attestant et une demande
// resolve-dast-target ; déclarant devenu non administrateur refusé ;
// analyse DAST refusée (aucun module DAST installé) : recette défavorable.
// 1.1.40 : politique en DAST actif, cible née active (confirmée par le
// déclarant) et analyse de recette déposée en mode actif.

import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { hashPassword } from '../../server/utils/password'
import { createTarget, getTarget } from '../../server/deploy/targets'
import { advanceRecette, createEphemeralTarget, declareRecettePolicy, recetteDeclareSchema, setRecetteDeps, type DastScanInput } from '../../server/deploy/recette'
import { recetteDepsFromDast } from '../../server/deploy/recette-deps'
import { createDastTarget } from '../../server/dast/targets'

describe.skipIf(!DATABASE_URL)('recette sur les cibles DAST du chantier A (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let projectId: string
  let adminId: number
  let targetId: string

  async function releaseRun(): Promise<{ scanId: string, deploymentId: string }> {
    const scanId = (await db.pool.query<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, status, verdict, finished_at)
       SELECT id, COALESCE((SELECT max(number) FROM scans WHERE project_id = $1), 0) + 1, 'release', 50, 'refs/tags/v1.0.0', $2, profile_id, gate_id, 'done', 'passed', now()
         FROM projects WHERE id = $1 RETURNING id::text`, [projectId, randomBytes(20).toString('hex')])).rows[0]!.id
    const deploymentId = (await db.pool.query<{ id: string }>(
      `INSERT INTO deployments (target_id, scan_id, status, finished_at) VALUES ($1, $2, 'succeeded', now()) RETURNING id::text`, [targetId, scanId])).rows[0]!.id
    return { scanId, deploymentId }
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-recette-dast-'))
    for (const d of ['incoming', 'tmp']) await mkdir(join(root, d), { recursive: true })
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    setConfig(loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: root,
      NUXT_CATALOG_INDEX_FILE: join(root, 'absent-index.json'), NUXT_MODULES_STATE_FILE: join(root, 'absent-state.json'),
    }))
    projectId = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('app', 'App', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`)).rows[0]!.id
    adminId = Number((await db.pool.query<{ id: string }>(`INSERT INTO users (username, role, password_hash) VALUES ('admin', 'admin', $1) RETURNING id`, [await hashPassword('x-long-password-for-tests')])).rows[0]!.id)
    const actor = { type: 'user' as const, userId: adminId, username: 'admin' }
    targetId = (await createTarget(db.pool, projectId, {
      kind: 'cd-trigger', environment: 'recette', on_trigger: 'release', enabled: true, config: { provider: 'forge', workflow: 'recette.yml' },
    } as never, actor)).id
    await declareRecettePolicy(db.pool, (await getTarget(db.pool, targetId))!, {
      url_pattern: 'https://*.recette.exemple.test', owner: 'Équipe recette', attestation: 'Autorisé par la responsable sécurité', ttl_minutes: 45,
    }, actor)
    setRecetteDeps(recetteDepsFromDast())
  })

  afterAll(async () => {
    setRecetteDeps(null)
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('cible éphémère créée par A : attestant humain, passive, échéance, demande de résolution', async () => {
    const { deploymentId } = await releaseRun()
    const r = await createEphemeralTarget(db.pool, deploymentId, { url: 'https://pr-1.recette.exemple.test' }, { type: 'system', username: 'oidc:forge' })
    const t = (await db.pool.query<Record<string, unknown>>('SELECT kind, mode, created_via, attested_by, project_id::text, deployment_id::text, expires_at, state FROM dast_targets WHERE id = $1', [r.target_id])).rows[0]!
    expect(t).toMatchObject({ kind: 'ephemeral', mode: 'passive', created_via: 'recette', attested_by: String(adminId), project_id: projectId, deployment_id: deploymentId, state: 'active' })
    const ttl = (t.expires_at as Date).getTime() - Date.now()
    expect(ttl).toBeGreaterThan(44 * 60_000)
    expect(ttl).toBeLessThanOrEqual(45 * 60_000)
    const files = await readdir(join(root, 'incoming'))
    const reqs = await Promise.all(files.map(async f => JSON.parse(await readFile(join(root, 'incoming', f), 'utf8')) as { type: string, params: Record<string, unknown> }))
    expect(reqs.some(q => q.type === 'resolve-dast-target' && q.params.target_id === r.target_id)).toBe(true)
  })

  it('déclarant qui n\'est plus administrateur : refusé par la recette comme par A', async () => {
    const { deploymentId } = await releaseRun()
    await db.pool.query(`UPDATE users SET role = 'operator' WHERE id = $1`, [adminId])
    await expect(createEphemeralTarget(db.pool, deploymentId, { url: 'https://pr-2.recette.exemple.test' }, { type: 'system', username: 'oidc:forge' }))
      .rejects.toMatchObject({ data: { code: 'E_RECETTE_POLICY' } })
    await db.pool.query(`UPDATE users SET role = 'admin' WHERE id = $1`, [adminId])
  })

  it('adaptateur : chaque refus de A rendu dans un code de la recette, sans texte libre', async () => {
    const deps = recetteDepsFromDast()
    const { deploymentId } = await releaseRun()
    const sys = { type: 'system' as const, username: 'system' }
    const base = {
      name: 'recette-adaptateur', url: 'https://pr-9.recette.exemple.test/', owner: 'equipe', attestation: 'autorisation écrite de recette', kind: 'ephemeral' as const,
      expiresAt: new Date(Date.now() + 3600_000), projectId, deploymentId, createdVia: 'recette' as const, attestedBy: adminId,
    }
    const code = async (input: typeof base) => (await deps.createTarget(db.pool, input, sys).catch((e: { data?: unknown }) => e.data)) as Record<string, unknown>
    expect(await code({ ...base, name: 'Nom Invalide !' })).toEqual({ code: 'E_RECETTE_URL' })
    await deps.createTarget(db.pool, base, sys)
    expect(await code(base)).toEqual({ code: 'E_RECETTE_STATE', reason: 'already-reported' })
    await db.pool.query(`UPDATE users SET role = 'operator' WHERE id = $1`, [adminId])
    try {
      expect(await code({ ...base, name: 'recette-adaptateur-2' })).toEqual({ code: 'E_RECETTE_POLICY', reason: 'declarer-not-admin' })
    }
    finally {
      await db.pool.query(`UPDATE users SET role = 'admin' WHERE id = $1`, [adminId])
    }
    // Erreur qui n'est pas de A (base injoignable) : remonte telle quelle.
    const boom = new Error('connexion perdue')
    const broken = {
      query: async () => {
        throw boom
      },
    }
    await expect(deps.createTarget(broken as never, { ...base, name: 'recette-adaptateur-3' }, sys)).rejects.toBe(boom)
  })

  it('analyse DAST refusée par enqueueScan (aucun module DAST) : recette défavorable, jamais favorable', async () => {
    const { scanId, deploymentId } = await releaseRun()
    const r = await createEphemeralTarget(db.pool, deploymentId, { url: 'https://pr-3.recette.exemple.test' }, { type: 'system', username: 'oidc:forge' })
    await db.pool.query(`UPDATE dast_targets SET addresses = '{192.0.2.10}' WHERE id = $1`, [r.target_id])
    const o = await advanceRecette(db.pool, scanId)
    expect(o).toMatchObject({ state: 'failed', reason: 'dast-unavailable' })
    const audit = await db.pool.query<{ details: { error: string } }>(`SELECT details FROM audit_log WHERE action = 'deploy.recette.dast' AND outcome = 'failure'`)
    expect(audit.rows[0]!.details.error).toMatch(/^E_/)
  })

  it('politique en DAST actif : confirmation exigée, cible née active, analyse de recette en mode actif', async () => {
    const declare = { url_pattern: 'https://*.recette.exemple.test', owner: 'Équipe recette', attestation: 'Autorisé par la responsable sécurité', ttl_minutes: 45, active: true }
    expect(recetteDeclareSchema.safeParse(declare).success).toBe(false)
    const actor = { type: 'user' as const, userId: adminId, username: 'admin' }
    const policy = await declareRecettePolicy(db.pool, (await getTarget(db.pool, targetId))!, recetteDeclareSchema.parse({ ...declare, confirm_active: true }), actor)
    expect(policy).toMatchObject({ active: true, declared_by: adminId })
    expect(policy).not.toHaveProperty('confirm_active')
    const audit = await db.pool.query<{ details: { active: boolean } }>(`SELECT details FROM audit_log WHERE action = 'deploy.recette.declare' ORDER BY id DESC LIMIT 1`)
    expect(audit.rows[0]!.details.active).toBe(true)
    const seen: DastScanInput[] = []
    const real = recetteDepsFromDast()
    setRecetteDeps({ createTarget: real.createTarget, enqueueDast: async (input) => {
      seen.push(input)
      return { scanId: (await db.pool.query<{ id: string }>('SELECT id::text FROM scans ORDER BY queued_at LIMIT 1')).rows[0]!.id }
    } })
    try {
      const { scanId, deploymentId } = await releaseRun()
      const r = await createEphemeralTarget(db.pool, deploymentId, { url: 'https://pr-4.recette.exemple.test' }, { type: 'system', username: 'oidc:forge' })
      const t = (await db.pool.query<Record<string, unknown>>('SELECT mode, active_confirmed_by, active_confirmed_at FROM dast_targets WHERE id = $1', [r.target_id])).rows[0]!
      expect(t).toMatchObject({ mode: 'active', active_confirmed_by: String(adminId) })
      expect(t.active_confirmed_at).toBeInstanceOf(Date)
      await db.pool.query(`UPDATE dast_targets SET addresses = '{192.0.2.11}' WHERE id = $1`, [r.target_id])
      expect(await advanceRecette(db.pool, scanId)).toMatchObject({ state: 'pending' })
      expect(seen).toEqual([expect.objectContaining({ targetId: r.target_id, mode: 'active' })])
    }
    finally {
      setRecetteDeps(recetteDepsFromDast())
      await declareRecettePolicy(db.pool, (await getTarget(db.pool, targetId))!, recetteDeclareSchema.parse({ ...declare, active: false }), actor)
    }
  })

  it('mode actif à la création : réservé aux cibles de recette', async () => {
    const sys = { type: 'system' as const, username: 'system' }
    await expect(createDastTarget(db.pool, { name: 'manuelle-active', url: 'https://app.exemple.test/', owner: 'equipe', attestation: 'autorisation écrite', attestedBy: adminId, active: true }, sys))
      .rejects.toMatchObject({ code: 'E_VALIDATION' })
  })
})
