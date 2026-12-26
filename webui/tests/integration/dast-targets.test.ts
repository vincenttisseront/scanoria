// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cibles DAST (0.10, chantier A, § 6.5, contrat 49) contre PostgreSQL :
// droits (personne admin seulement, compte agent refusé, lecture pour tous),
// mode actif confirmé, authentification jamais rendue ni journalisée,
// authorizeDastScan (cible suspendue, expirée, d'un autre projet, non
// épinglée, mode non confirmé, application LLM d'un projet sans IA), mise en
// file (cible explicite, cible du projet pour release, jamais de fusion,
// rejeu), analyse à la demande.

import { mkdir, mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { randomBytes } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig, type ConsoleConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { decryptSecret } from '../../server/utils/secrets'
import type { Role } from '#shared/schemas'
import {
  DastError, confirmActiveMode, createDastTarget, getDastTarget, listDastTargets, projectDastTarget, removeDastTarget,
  resolveDastTarget, setDastTargetAuth, setDastTargetState, setPassiveMode, type CreateDastTargetInput,
} from '../../server/dast/targets'
import { authorizeDastScan } from '../../server/dast/authorize'
import { launchDastScan } from '../../server/dast/scans'
import { enqueueScan, EnqueueScanError } from '../../server/scans/enqueue'
import targetsGet from '../../server/api/dast/targets/index.get'
import targetsPost from '../../server/api/dast/targets/index.post'
import targetGet from '../../server/api/dast/targets/[id].get'
import targetDelete from '../../server/api/dast/targets/[id].delete'
import statePost from '../../server/api/dast/targets/[id]/state.post'
import activePost from '../../server/api/dast/targets/[id]/active.post'
import activeDelete from '../../server/api/dast/targets/[id]/active.delete'
import recettePost from '../../server/api/dast/targets/[id]/recette.post'
import resolvePost from '../../server/api/dast/targets/[id]/resolve.post'
import authPut from '../../server/api/dast/targets/[id]/auth.put'
import scansPost from '../../server/api/dast/targets/[id]/scans.post'

/** Valeur d'authentification factice générée à l'exécution (jamais écrite dans le dépôt). */
const fakeCookie = () => `session=${randomBytes(20).toString('hex')}`
const ATTESTATION = 'Test autorisé par l’équipe propriétaire, ticket interne 42.'

describe.skipIf(!DATABASE_URL)('cibles DAST (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let cfg: ConsoleConfig
  let server: Server
  let base: string
  let project: string
  let other: string
  let noAi: string
  const users: Record<Role | 'agent', number> = { viewer: 0, operator: 0, admin: 0, agent: 0 }
  const actor = (who: Role | 'agent' = 'admin') => ({ type: 'user' as const, userId: users[who], username: who, ip: '192.0.2.1' })
  const input = (over: Partial<CreateDastTargetInput> = {}): CreateDastTargetInput => ({
    name: `cible-${randomBytes(3).toString('hex')}`, url: 'https://recette.exemple.test/', owner: 'Équipe boutique',
    attestation: ATTESTATION, projectId: project, attestedBy: users.admin, ...over,
  })
  const pin = (id: string, addrs = ['192.0.2.10']) => db.pool.query('UPDATE dast_targets SET addresses = $2::inet[] WHERE id = $1', [id, addrs])

  async function call(path: string, role: Role | 'agent' | null, init: { method?: string, json?: unknown } = {}) {
    const res = await fetch(`${base}${path}`, {
      method: init.method ?? 'GET',
      headers: { ...(role ? { 'x-test-role': role } : {}), ...(init.json === undefined ? {} : { 'content-type': 'application/json' }) },
      body: init.json === undefined ? undefined : JSON.stringify(init.json),
    })
    const text = await res.text()
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- réponses JSON lues librement par les assertions
    let data: Record<string, any> = {}
    try {
      data = JSON.parse(text)
    }
    catch { /* corps vide */ }
    return { status: res.status, data, text }
  }

  async function requestFiles(): Promise<string> {
    const dir = join(root, 'requests/incoming')
    const files = (await readdir(dir)).sort((a, b) => a.localeCompare(b))
    return (await Promise.all(files.map(f => readFile(join(dir, f), 'utf8')))).join('\n')
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-dast-'))
    for (const d of ['requests/incoming', 'requests/tmp']) await mkdir(join(root, d), { recursive: true })
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    cfg = loadConfig({ NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests'), NUXT_STATE_FILE: join(root, 'state.json') })
    setConfig(cfg)
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    users.agent = Number((await createUser(db.pool, { username: 'agent', role: 'admin', password: 'agent-long-password' })).id)
    await db.pool.query(`UPDATE users SET kind = 'agent' WHERE id = $1`, [users.agent])
    const newProject = async (slug: string, aiOptOut = false) => (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id, ai_opt_out)
       VALUES ($1, $1, 'git', 'https://forge.exemple.test/equipe/' || $1 || '.git', 'main',
               (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $2) RETURNING id::text`,
      [slug, aiOptOut])).rows[0]!.id
    project = await newProject('boutique')
    other = await newProject('autre')
    noAi = await newProject('sans-ia', true)

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | 'agent' | undefined
      if (role) {
        const r: Role = role === 'agent' ? 'admin' : role
        event.context.auth = { user: { id: users[role], username: role, displayName: null, role: r, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
      }
    }))
    const router = createRouter()
    router.get('/api/dast/targets', targetsGet)
    router.post('/api/dast/targets', targetsPost)
    router.get('/api/dast/targets/:id', targetGet)
    router.delete('/api/dast/targets/:id', targetDelete)
    router.post('/api/dast/targets/:id/state', statePost)
    router.post('/api/dast/targets/:id/active', activePost)
    router.delete('/api/dast/targets/:id/active', activeDelete)
    router.post('/api/dast/targets/:id/recette', recettePost)
    router.post('/api/dast/targets/:id/resolve', resolvePost)
    router.put('/api/dast/targets/:id/auth', authPut)
    router.post('/api/dast/targets/:id/scans', scansPost)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('droits : lecture pour tous, déclaration par une personne admin seulement', async () => {
    const body = { name: 'api-cible', url: 'https://api.exemple.test/', owner: 'Équipe API', attestation: ATTESTATION, project_id: project }
    expect((await call('/api/dast/targets', null)).status).toBe(401)
    expect((await call('/api/dast/targets', 'viewer')).status).toBe(200)
    expect((await call('/api/dast/targets', 'operator', { method: 'POST', json: body })).status).toBe(403)
    // Compte agent de rôle admin : refusé (jamais une identité non humaine).
    const agent = await call('/api/dast/targets', 'agent', { method: 'POST', json: body })
    expect(agent.status).toBe(403)
    expect(agent.data.data.reason).toBe('not-human')
    // Propriétaire et attestation obligatoires.
    expect((await call('/api/dast/targets', 'admin', { method: 'POST', json: { ...body, owner: '' } })).status).toBe(400)
    expect((await call('/api/dast/targets', 'admin', { method: 'POST', json: { ...body, attestation: 'court' } })).status).toBe(400)
    const created = await call('/api/dast/targets', 'admin', { method: 'POST', json: body })
    expect(created.status).toBe(202)
    expect(created.data.target).toMatchObject({ name: 'api-cible', mode: 'passive', state: 'active', attested_by: 'admin', created_via: 'manual' })
    expect((await call('/api/dast/targets', 'admin', { method: 'POST', json: body })).status).toBe(409)
    expect(await requestFiles()).toContain(`"target_id":"${created.data.target.id}"`)
    // Écritures refusées à un opérateur et à un agent.
    const id = created.data.target.id as string
    expect((await call(`/api/dast/targets/${id}/state`, 'operator', { method: 'POST', json: { state: 'suspended' } })).status).toBe(403)
    expect((await call(`/api/dast/targets/${id}/active`, 'agent', { method: 'POST', json: { confirm: true, url: body.url } })).status).toBe(403)
    expect((await call(`/api/dast/targets/${id}`, 'agent', { method: 'DELETE' })).status).toBe(403)
    expect((await call(`/api/dast/targets/${id}`, 'viewer')).data.target.id).toBe(id)
    expect((await call('/api/dast/targets/00000000-0000-4000-8000-000000000001', 'viewer')).status).toBe(404)
  })

  it('URL : identifiants, schéma, IPv6 ou nom court refusés ; échéance d’une recette bornée', async () => {
    for (const url of ['https://user:pw@app.exemple.test/', 'ftp://app.exemple.test/', 'https://[2001:db8::1]/', 'https://intranet/', 'https://app.exemple.test?x=1']) {
      await expect(createDastTarget(db.pool, input({ url }), actor())).rejects.toMatchObject({ code: 'E_VALIDATION', reason: 'url' })
    }
    await expect(createDastTarget(db.pool, input({ kind: 'ephemeral' }), actor())).rejects.toMatchObject({ reason: 'expiry-required' })
    await expect(createDastTarget(db.pool, input({ kind: 'ephemeral', expiresAt: new Date(Date.now() + 40 * 86_400_000) }), actor()))
      .rejects.toMatchObject({ reason: 'expiry-too-far' })
    await expect(createDastTarget(db.pool, input({ expiresAt: new Date(Date.now() + 86_400_000) }), actor())).rejects.toMatchObject({ reason: 'expiry-permanent' })
    const insecure = await createDastTarget(db.pool, input({ url: 'http://198.51.100.20:8080/app' }), actor())
    expect(insecure.target.url).toBe('http://198.51.100.20:8080/app')
  })

  it('authentification : chiffrée, jamais rendue par l’API, l’audit ni la demande au helper', async () => {
    const cookie = fakeCookie()
    const { target } = await createDastTarget(db.pool, input({ auth: { header: 'Cookie', value: cookie } }), actor())
    expect(target.auth).toEqual({ header: 'Cookie', hint: `…${cookie.slice(-4)}` })
    const api = await call(`/api/dast/targets/${target.id}`, 'admin')
    const list = await call('/api/dast/targets', 'admin')
    const audit = await db.pool.query<{ details: unknown }>('SELECT details FROM audit_log')
    const reqs = await db.pool.query<{ params: unknown }>('SELECT params FROM helper_requests')
    for (const text of [api.text, list.text, JSON.stringify(audit.rows), JSON.stringify(reqs.rows), await requestFiles()]) {
      expect(text).not.toContain(cookie)
    }
    const cred = await db.pool.query<{ id: string }>('SELECT auth_credential_id::text AS id FROM dast_targets WHERE id = $1', [target.id])
    expect(await decryptSecret(db.pool, cred.rows[0]!.id)).toMatchObject({ kind: 'target-auth', value: `Cookie: ${cookie}`, username: 'Cookie' })
    // En-tête de transport refusé ; rotation puis effacement.
    expect((await call(`/api/dast/targets/${target.id}/auth`, 'admin', { method: 'PUT', json: { auth: { header: 'Host', value: 'x' } } })).status).toBe(400)
    const next = fakeCookie()
    const rotated = await call(`/api/dast/targets/${target.id}/auth`, 'admin', { method: 'PUT', json: { auth: { header: 'Cookie', value: next } } })
    expect(rotated.status).toBe(200)
    expect(rotated.text).not.toContain(next)
    expect((await decryptSecret(db.pool, cred.rows[0]!.id)).value).toBe(`Cookie: ${next}`)
    expect((await setDastTargetAuth(db.pool, target.id, null, actor())).auth).toBeNull()
    expect((await db.pool.query('SELECT 1 FROM credentials WHERE id = $1', [cred.rows[0]!.id])).rowCount).toBe(0)
    // Retrait : l'authentification disparaît avec la cible.
    const again = await createDastTarget(db.pool, input({ auth: { header: 'Authorization', value: `Bearer ${randomBytes(16).toString('hex')}` } }), actor())
    const c2 = (await db.pool.query<{ id: string }>('SELECT auth_credential_id::text AS id FROM dast_targets WHERE id = $1', [again.target.id])).rows[0]!.id
    const removed = await removeDastTarget(db.pool, again.target.id, actor())
    expect(removed.target.state).toBe('removed')
    expect((await db.pool.query('SELECT 1 FROM credentials WHERE id = $1', [c2])).rowCount).toBe(0)
    expect((await listDastTargets(db.pool)).some(x => x.id === again.target.id)).toBe(false)
    expect((await listDastTargets(db.pool, { includeRemoved: true })).some(x => x.id === again.target.id)).toBe(true)
    // 1.2.5 : le nom d'une cible retirée peut être redéclaré ; deux cibles vivantes du même nom, jamais.
    const reused = await createDastTarget(db.pool, input({ name: again.target.name }), actor())
    expect(reused.target.id).not.toBe(again.target.id)
    await expect(createDastTarget(db.pool, input({ name: again.target.name }), actor())).rejects.toMatchObject({ code: 'E_EXISTS' })
    await expect(db.pool.query(`INSERT INTO dast_targets (name, url, owner, attestation, attested_by, kind)
      VALUES ($1, 'https://x.exemple.test/', 'x', $2, $3, 'permanent')`, [again.target.name, ATTESTATION, users.admin])).rejects.toMatchObject({ code: '23505' })
  })

  it('mode actif : confirmation explicite, URL identique, adresses épinglées ; tracé', async () => {
    const { target } = await createDastTarget(db.pool, input(), actor())
    const url = `/api/dast/targets/${target.id}/active`
    expect((await call(url, 'admin', { method: 'POST', json: { url: target.url } })).status).toBe(400)
    expect((await call(url, 'admin', { method: 'POST', json: { confirm: false, url: target.url } })).status).toBe(400)
    expect((await call(url, 'admin', { method: 'POST', json: { confirm: true, url: target.url } })).data.data.reason).toBe('target-unresolved')
    await pin(target.id)
    expect((await call(url, 'admin', { method: 'POST', json: { confirm: true, url: 'https://autre.exemple.test/' } })).data.data.reason).toBe('target-changed')
    const ok = await call(url, 'admin', { method: 'POST', json: { confirm: true, url: target.url } })
    expect(ok.status).toBe(202)
    expect(ok.data.target).toMatchObject({ mode: 'active', active_confirmed_by: 'admin' })
    const a = await db.pool.query<{ details: Record<string, unknown> }>(`SELECT details FROM audit_log WHERE action = 'dast.target.active.confirm' AND target_id = $1`, [target.id])
    expect(a.rows[0]?.details).toMatchObject({ url: target.url, addresses: ['192.0.2.10'], confirmed: true })
    expect((await call(url, 'admin', { method: 'DELETE' })).data.target).toMatchObject({ mode: 'passive', active_confirmed_by: null })
  })

  it('recette manuelle (1.1.41) : cible éphémère seulement, URL retapée, pas de production, 24 h au plus ; tracé', async () => {
    const permanent = (await createDastTarget(db.pool, input(), actor())).target
    await pin(permanent.id)
    const ok = { url: permanent.url, not_production: true, confirm: true }
    const r1 = await call(`/api/dast/targets/${permanent.id}/recette`, 'admin', { method: 'POST', json: ok })
    expect(r1.status).toBe(409)
    expect(r1.data.data.reason).toBe('recette-permanent')

    const in3days = new Date(Date.now() + 3 * 86_400_000)
    const { target } = await createDastTarget(db.pool, input({ kind: 'ephemeral', expiresAt: in3days }), actor())
    const url = `/api/dast/targets/${target.id}/recette`
    const body = { url: target.url, not_production: true, confirm: true, ttl_minutes: 60 }
    expect((await call(url, 'admin', { method: 'POST', json: body })).data.data.reason).toBe('target-unresolved')
    await pin(target.id)
    // Confirmations incomplètes, durée hors bornes : refusées par le schéma.
    expect((await call(url, 'admin', { method: 'POST', json: { ...body, not_production: false } })).status).toBe(400)
    expect((await call(url, 'admin', { method: 'POST', json: { ...body, confirm: undefined } })).status).toBe(400)
    expect((await call(url, 'admin', { method: 'POST', json: { ...body, ttl_minutes: 1441 } })).status).toBe(400)
    expect((await call(url, 'admin', { method: 'POST', json: { ...body, url: 'https://autre.exemple.test/' } })).data.data.reason).toBe('recette-url-mismatch')
    // Personnes admin seulement : opérateur et compte agent refusés.
    expect((await call(url, 'operator', { method: 'POST', json: body })).status).toBe(403)
    expect((await call(url, 'agent', { method: 'POST', json: body })).status).toBe(403)

    const res = await call(url, 'admin', { method: 'POST', json: body })
    expect(res.status).toBe(202)
    expect(res.data.target).toMatchObject({ created_via: 'recette', kind: 'ephemeral', mode: 'active', active_confirmed_by: 'admin' })
    const left = new Date(res.data.target.expires_at).getTime() - Date.now()
    expect(left).toBeGreaterThan(55 * 60_000)
    expect(left).toBeLessThanOrEqual(61 * 60_000)
    expect(await requestFiles()).toContain(target.id)
    const a = await db.pool.query<{ details: Record<string, unknown> }>(`SELECT details FROM audit_log WHERE action = 'dast.target.recette.manual' AND target_id = $1`, [target.id])
    expect(a.rows[0]?.details).toMatchObject({ url: target.url, previous_created_via: 'manual', not_production: true, ttl_minutes: 60, mode: 'active' })

    // Jamais prolongée au-delà de l'échéance déclarée.
    const soon = new Date(Date.now() + 30 * 60_000)
    const short = (await createDastTarget(db.pool, input({ kind: 'ephemeral', expiresAt: soon }), actor())).target
    await pin(short.id)
    const r2 = await call(`/api/dast/targets/${short.id}/recette`, 'admin', { method: 'POST', json: { url: short.url, not_production: true, confirm: true, ttl_minutes: 1440 } })
    expect(r2.status).toBe(202)
    expect(new Date(r2.data.target.expires_at).getTime()).toBe(new Date(short.expires_at!).getTime())

    // Échue mais pas encore marquée « expired » : refusée.
    const late = (await createDastTarget(db.pool, input({ kind: 'ephemeral', expiresAt: in3days }), actor())).target
    await pin(late.id)
    await db.pool.query(`UPDATE dast_targets SET expires_at = now() - interval '1 minute' WHERE id = $1`, [late.id])
    const r3 = await call(`/api/dast/targets/${late.id}/recette`, 'admin', { method: 'POST', json: { url: late.url, not_production: true, confirm: true } })
    expect(r3.status).toBe(409)
    expect(r3.data.data.reason).toBe('target-expired')
  })

  it('authorizeDastScan : refus explicites, mode actif seulement confirmé', async () => {
    const { target } = await createDastTarget(db.pool, input(), actor())
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'passive', projectId: project })).toEqual({ ok: false, reason: 'target-unresolved' })
    await pin(target.id)
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'passive', projectId: project })).toMatchObject({ ok: true, mode: 'passive' })
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'active', projectId: project })).toEqual({ ok: false, reason: 'mode-not-confirmed' })
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'passive', projectId: other })).toEqual({ ok: false, reason: 'target-other-project' })
    await confirmActiveMode(db.pool, target.id, { confirm: true, url: target.url }, actor())
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'active', projectId: project })).toMatchObject({ ok: true, mode: 'active' })
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'passive', projectId: project })).toMatchObject({ ok: true, mode: 'passive' })
    await setPassiveMode(db.pool, target.id, actor())
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'active', projectId: project })).toEqual({ ok: false, reason: 'mode-not-confirmed' })
    // Suspendue, reprise ; expirée (non reprise) ; retirée ; inconnue.
    await setDastTargetState(db.pool, target.id, 'suspended', actor())
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'passive', projectId: project })).toEqual({ ok: false, reason: 'target-suspended' })
    await setDastTargetState(db.pool, target.id, 'active', actor())
    await db.pool.query(`UPDATE dast_targets SET kind = 'ephemeral', expires_at = now() - interval '1 minute' WHERE id = $1`, [target.id])
    expect(await authorizeDastScan(db.pool, { targetId: target.id, mode: 'passive', projectId: project })).toEqual({ ok: false, reason: 'target-expired' })
    expect((await getDastTarget(db.pool, target.id))?.state).toBe('expired')
    await expect(setDastTargetState(db.pool, target.id, 'active', actor())).rejects.toMatchObject({ reason: 'target-expired' })
    expect(await projectDastTarget(db.pool, project)).not.toEqual({ id: target.id })
    expect(await authorizeDastScan(db.pool, { targetId: '00000000-0000-4000-8000-000000000001', mode: 'passive', projectId: project })).toEqual({ ok: false, reason: 'target-missing' })
    expect(await authorizeDastScan(db.pool, { scanId: 'pas-un-uuid' })).toEqual({ ok: false, reason: 'target-missing' })
    // Application LLM : refusée à un projet « aucun envoi à l'IA ».
    const llm = await createDastTarget(db.pool, input({ llmApp: true, projectId: null }), actor())
    await pin(llm.target.id)
    expect(await authorizeDastScan(db.pool, { targetId: llm.target.id, mode: 'passive', projectId: noAi })).toEqual({ ok: false, reason: 'project-no-send' })
    expect(await authorizeDastScan(db.pool, { targetId: llm.target.id, mode: 'passive', projectId: project })).toMatchObject({ ok: true })
  })

  it('mise en file : cible explicite, cible du projet pour release, jamais de fusion, rejeu', async () => {
    await db.pool.query(`UPDATE dast_targets SET state = 'suspended' WHERE project_id = $1 AND state <> 'removed'`, [project])
    const { target } = await createDastTarget(db.pool, input(), actor())
    await pin(target.id)
    const one = await enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'dast', profileSlug: 'dast', dast: { targetId: target.id, mode: 'passive' } })
    const two = await enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'dast', profileSlug: 'dast', dast: { targetId: target.id, mode: 'passive' } })
    expect(two.merged).toBe(false)
    expect(two.scanId).not.toBe(one.scanId)
    const row = await db.pool.query<{ dast_target_id: string, dast_mode: string, trigger: string, priority: number }>(
      'SELECT dast_target_id::text, dast_mode, trigger, priority FROM scans WHERE id = $1', [one.scanId])
    expect(row.rows[0]).toMatchObject({ dast_target_id: target.id, dast_mode: 'passive', trigger: 'dast', priority: 50 })
    expect(await authorizeDastScan(db.pool, { scanId: one.scanId })).toMatchObject({ ok: true, mode: 'passive' })
    // Mode actif non confirmé : refusé avec sa raison.
    const refused = await enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'dast', profileSlug: 'dast', dast: { targetId: target.id, mode: 'active' } })
      .catch((e: unknown) => e)
    expect(refused).toBeInstanceOf(EnqueueScanError)
    expect(refused).toMatchObject({ code: 'E_SCAN_DAST', dastReason: 'mode-not-confirmed' })
    // Déclencheurs sans DAST (trial : hors du type public, garde défensive de enqueueScan).
    await expect(enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'trial' as never, dast: { targetId: target.id, mode: 'passive' } }))
      .rejects.toMatchObject({ code: 'E_SCAN_DAST' })
    // Release : la cible active du projet est prise, en passif ; profil rapide : aucune cible.
    const release = await enqueueScan(db.pool, { projectId: project, ref: 'v1.0.0', trigger: 'release', profileSlug: 'release' })
    const quick = await enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'manual', profileSlug: 'rapide' })
    const other2 = await enqueueScan(db.pool, { projectId: other, ref: 'v1.0.0', trigger: 'release', profileSlug: 'release' })
    const rows = await db.pool.query<{ id: string, dast_target_id: string | null, dast_mode: string | null }>(
      'SELECT id::text, dast_target_id::text, dast_mode FROM scans WHERE id = ANY($1::uuid[])', [[release.scanId, quick.scanId, other2.scanId]])
    const by = new Map(rows.rows.map(r => [r.id, r]))
    expect(by.get(release.scanId)).toMatchObject({ dast_target_id: target.id, dast_mode: 'passive' })
    expect(by.get(quick.scanId)).toMatchObject({ dast_target_id: null, dast_mode: null })
    expect(by.get(other2.scanId)).toMatchObject({ dast_target_id: null })
    // Rejeu : cible d'origine réautorisée ; refusé si la cible est suspendue entre-temps.
    await db.pool.query(`UPDATE scans SET plan = '{"version":1}'::jsonb, status = 'done' WHERE id = $1`, [one.scanId])
    const replay = await enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'replay', replayOf: one.scanId })
    expect((await db.pool.query<{ t: string }>('SELECT dast_target_id::text AS t FROM scans WHERE id = $1', [replay.scanId])).rows[0]?.t).toBe(target.id)
    await setDastTargetState(db.pool, target.id, 'suspended', actor())
    await expect(enqueueScan(db.pool, { projectId: project, ref: 'main', trigger: 'replay', replayOf: one.scanId }))
      .rejects.toMatchObject({ code: 'E_SCAN_DAST', dastReason: 'target-suspended' })
    expect(await authorizeDastScan(db.pool, { scanId: one.scanId })).toEqual({ ok: false, reason: 'target-suspended' })
  })

  it('analyse à la demande : opérateur en passif, administrateur en actif confirmé, projet requis pour une cible commune', async () => {
    const { target } = await createDastTarget(db.pool, input({ projectId: null }), actor())
    await pin(target.id)
    const path = `/api/dast/targets/${target.id}/scans`
    expect((await call(path, 'viewer', { method: 'POST', json: { project_id: project } })).status).toBe(403)
    expect((await call(path, 'operator', { method: 'POST', json: {} })).data.data.reason).toBe('project-required')
    const ok = await call(path, 'operator', { method: 'POST', json: { project_id: project } })
    expect(ok.status).toBe(202)
    expect(ok.data.url).toBe(`/scans/${ok.data.scan_id}`)
    expect((await call(path, 'operator', { method: 'POST', json: { project_id: project, mode: 'active' } })).status).toBe(403)
    expect((await call(path, 'admin', { method: 'POST', json: { project_id: project, mode: 'active' } })).data.data.reason).toBe('mode-not-confirmed')
    await confirmActiveMode(db.pool, target.id, { confirm: true, url: target.url }, actor())
    expect((await call(path, 'admin', { method: 'POST', json: { project_id: project, mode: 'active' } })).status).toBe(202)
    await expect(launchDastScan(db.pool, target.id, { projectId: project, mode: 'passive' }, actor('agent'))).rejects.toMatchObject({ reason: 'not-human' })
    // 1.6.19 : seul un module actif (agent navigateur) installé : un test passif serait accepté sans rien tester.
    const browserOnly = async () => [{ id: 'browser-agent', name: 'Agent navigateur', ai: true, constraints: { llm_app: false, kinds: ['permanent' as const, 'ephemeral' as const], created_via: ['manual' as const, 'surface' as const, 'recette' as const], modes: ['active' as const] } }]
    await expect(launchDastScan(db.pool, target.id, { projectId: project, mode: 'passive' }, actor(), browserOnly)).rejects.toMatchObject({ reason: 'passive-no-module' })
    expect((await launchDastScan(db.pool, target.id, { projectId: project, mode: 'active' }, actor(), browserOnly)).number).toBeGreaterThan(0)
    const withZap = async () => [...await browserOnly(), { id: 'zap', name: 'ZAP', ai: false, constraints: null }]
    expect((await launchDastScan(db.pool, target.id, { projectId: project, mode: 'passive' }, actor(), withZap)).number).toBeGreaterThan(0)
    const audit = await db.pool.query<{ n: number }>(`SELECT count(*)::int AS n FROM audit_log WHERE action = 'dast.scan.request' AND outcome = 'success'`)
    expect(audit.rows[0]!.n).toBe(4)
  })

  it('nouvelle résolution : demande déposée, acceptation explicite des nouvelles adresses', async () => {
    const { target } = await createDastTarget(db.pool, input(), actor())
    const plain = await call(`/api/dast/targets/${target.id}/resolve`, 'admin', { method: 'POST', json: {} })
    expect(plain.status).toBe(202)
    // Le helper a traité la demande de la déclaration, puis signalé un changement de résolution.
    await db.pool.query(`UPDATE helper_requests SET status = 'ok', code = 'OK', finished_at = now() - interval '1 second' WHERE params->>'target_id' = $1 AND id <> $2`, [target.id, plain.data.request_id])
    await db.pool.query(`UPDATE helper_requests SET status = 'error', code = 'E_DAST_RESOLUTION_CHANGED', finished_at = now() WHERE id = $1`, [plain.data.request_id])
    expect((await getDastTarget(db.pool, target.id))?.request).toMatchObject({ code: 'E_DAST_RESOLUTION_CHANGED' })
    const accepted = await resolveDastTarget(db.pool, target.id, true, actor())
    const req = await db.pool.query<{ params: Record<string, unknown> }>('SELECT params FROM helper_requests WHERE id = $1', [accepted.requestId])
    expect(req.rows[0]?.params).toMatchObject({ target_id: target.id, accept_change: true })
    expect(accepted.target.request).toMatchObject({ id: accepted.requestId, status: 'pending' })
    await expect(resolveDastTarget(db.pool, target.id, false, actor('operator'))).rejects.toBeInstanceOf(DastError)
  })
})
