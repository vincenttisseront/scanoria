// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Runners CI (0.9, chantier D, § 8) contre PostgreSQL : refus d'un dépôt
// public et d'une facturation GitHub non acceptée, jeton jamais rendu ni
// journalisé, demandes au helper, application de ses résultats, visibilité
// relue, runs-on des modèles CI (J3), rôles des routes.

import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'
import { fakeToken } from '../helpers/fake-forge'
import { loadConfig, setConfig, type ConsoleConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { encryptSecret } from '../../server/utils/secrets'
import { setForgeTransport } from '../../server/forges/http'
import type { Role } from '#shared/schemas'
import { GITHUB_BILLING_VERSION } from '#shared/runners'
import {
  acceptBilling, activeRunnerRegistrations, applyRunnerResults, createRegistration, getBillingAck, listRegistrations, recheckVisibility,
  removeRegistration, RunnerError, runnerModuleForge, type RunnerContext,
} from '../../server/runners/registrations'
import { runnersPass } from '../../server/runners/pass'
import { runnerLabelsFor } from '../../server/runners/templates'
import { renderWorkflow } from '../../server/ci/templates'
import runnersGet from '../../server/api/runners/index.get'
import runnersPost from '../../server/api/runners/index.post'
import runnerDelete from '../../server/api/runners/[id].delete'
import runnerJobs from '../../server/api/runners/[id]/jobs.get'
import billingPost from '../../server/api/runners/billing.post'

const DIGEST = 'a'.repeat(64)
function catalogModule(id: string, forge: 'forgejo' | 'github') {
  return {
    id, name: id, type: 'runner', version: '1.0.0', license: { spdx: 'MIT', restrictions: 'none' },
    image: `ghcr.io/exemple/${id}@sha256:${DIGEST}`, runner: { forge },
  }
}
function installed(id: string) {
  return { id, version: '1.0.0', type: 'runner', status: 'healthy', enabled: true, installed_at: '2026-11-29T08:00:00Z', options: {}, testbed: null }
}

describe.skipIf(!DATABASE_URL)('runners CI (PostgreSQL réel)', () => {
  let db: TestDatabase
  let root: string
  let cfg: ConsoleConfig
  let server: Server
  let base: string
  let forgejo: string
  let github: string
  let project: string
  const users: Record<Role, number> = { viewer: 0, operator: 0, admin: 0 }
  const visibility = new Map<string, 'private' | 'public' | 'down'>()
  const ctx = (): RunnerContext => ({
    cfg,
    actor: { type: 'user', userId: users.admin, username: 'admin', ip: '192.0.2.1' },
    requester: { userId: users.admin, username: 'admin', address: '192.0.2.1' },
    deps: {
      visibility: async (_a, scope) => {
        const v = visibility.get(scope) ?? 'private'
        if (v === 'down') throw new Error('down')
        return v
      },
      registrationToken: async (_a, scope) => {
        if (scope.startsWith('panne')) throw new Error('down')
        return fakeToken()
      },
    },
  })

  async function call(path: string, role: Role, init: { method?: string, json?: unknown } = {}) {
    const res = await fetch(`${base}${path}`, {
      method: init.method ?? 'GET',
      headers: { 'x-test-role': role, ...(init.json === undefined ? {} : { 'content-type': 'application/json' }) },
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

  async function requests(): Promise<{ type: string, params: Record<string, unknown> }[]> {
    const dir = join(root, 'requests/incoming')
    const out = []
    for (const f of (await readdir(dir)).sort((a, b) => a.localeCompare(b))) out.push(JSON.parse(await readFile(join(dir, f), 'utf8')))
    return out
  }

  async function finish(requestId: string, status: 'ok' | 'error', code: string | null = null) {
    await db.pool.query('UPDATE helper_requests SET status = $2, code = $3, message = $4 WHERE id = $1', [requestId, status, code, code ? 'détail' : null])
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    root = await mkdtemp(join(tmpdir(), 'scanoria-runners-'))
    for (const d of ['requests/incoming', 'requests/tmp']) await mkdir(join(root, d), { recursive: true })
    await writeFile(join(root, 'index.json'), JSON.stringify({
      schema: 1, version: 25, generated_at: '2026-11-29T08:00:00Z', packs: [],
      modules: [catalogModule('forgejo-runner', 'forgejo'), catalogModule('github-runner', 'github')],
    }))
    await writeFile(join(root, 'modules.json'), JSON.stringify({
      version: 1, updated_at: '2026-11-29T08:00:00Z', operations: [], modules: [installed('forgejo-runner'), installed('github-runner')],
    }))
    await writeFile(join(root, 'runners.json'), JSON.stringify({ registrations: {} }))
    process.env.NUXT_SECRET_KEY_FILE = join(root, 'secret.key')
    cfg = loadConfig({
      NUXT_DATABASE_URL: db.url, NUXT_REQUESTS_DIR: join(root, 'requests'), NUXT_STATE_FILE: join(root, 'state.json'),
      NUXT_CATALOG_INDEX_FILE: join(root, 'index.json'), NUXT_MODULES_STATE_FILE: join(root, 'modules.json'),
    })
    setConfig(cfg)
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    }
    const forge = async (kind: string, name: string, url: string) => {
      const cred = await encryptSecret(db.pool, { kind: 'token', value: fakeToken() })
      return (await db.pool.query<{ id: string }>('INSERT INTO forges (kind, name, base_url, credential_id) VALUES ($1, $2, $3, $4) RETURNING id::text', [kind, name, url, cred])).rows[0]!.id
    }
    forgejo = await forge('forgejo', 'interne', 'https://forge.exemple.test')
    github = await forge('github', 'github', 'https://github.com')
    project = (await db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, forge_id, repo_full_name, profile_id, gate_id)
       VALUES ('app', 'App', 'git', 'https://forge.exemple.test/equipe/app.git', $1, 'equipe/app', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`, [forgejo])).rows[0]!.id

    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      if (role) event.context.auth = { user: { id: users[role], username: role, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/runners', runnersGet)
    router.post('/api/runners', runnersPost)
    router.delete('/api/runners/:id', runnerDelete)
    router.get('/api/runners/:id/jobs', runnerJobs)
    router.post('/api/runners/billing', billingPost)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })

  afterAll(async () => {
    setForgeTransport()
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    delete process.env.NUXT_SECRET_KEY_FILE
    await db?.drop()
    if (root) await rm(root, { recursive: true, force: true })
  })

  it('module : forge déduite du manifeste, module absent ou non runner refusé', async () => {
    expect(await runnerModuleForge(cfg, 'forgejo-runner')).toBe('forgejo')
    expect(await runnerModuleForge(cfg, 'github-runner')).toBe('github')
    await expect(runnerModuleForge(cfg, 'trivy')).rejects.toBeInstanceOf(RunnerError)
    await expect(createRegistration(db.pool, { module_id: 'github-runner', forge_id: forgejo, scope: 'equipe/app', labels: ['scanoria'] }, ctx()))
      .rejects.toMatchObject({ code: 'E_PRECONDITION' })
  })

  it('Forgejo : jeton demandé à la forge, chiffré, demande register-runner déposée, jamais de jeton', async () => {
    const out = await createRegistration(db.pool, { module_id: 'forgejo-runner', forge_id: forgejo, scope: 'equipe/app', labels: ['scanoria', 'linux'] }, ctx())
    expect(out.registration.status).toBe('pending')
    expect(out.requestId).toBeTruthy()
    const reqs = await requests()
    expect(reqs.at(-1)).toMatchObject({ type: 'register-runner', params: { module_id: 'forgejo-runner', registration_id: out.registration.id } })
    expect(JSON.stringify(reqs)).not.toMatch(/scn_/)
    const cred = await db.pool.query<{ kind: string }>('SELECT c.kind FROM runner_registrations r JOIN credentials c ON c.id = r.credential_id WHERE r.id = $1', [out.registration.id])
    expect(cred.rows[0]?.kind).toBe('runner-token')
    // Doublon refusé tant que l'enregistrement est actif.
    await expect(createRegistration(db.pool, { module_id: 'forgejo-runner', forge_id: forgejo, scope: 'equipe/app', labels: ['scanoria'] }, ctx()))
      .rejects.toMatchObject({ code: 'E_EXISTS' })

    // Résultat du helper : enregistré ; runs-on des modèles CI (J3).
    await finish(out.requestId!, 'ok')
    expect(await applyRunnerResults(db.pool)).toBe(1)
    expect(await applyRunnerResults(db.pool)).toBe(0)
    const [reg] = await listRegistrations(db.pool, cfg, 'forgejo-runner')
    expect(reg).toMatchObject({ status: 'registered', labels: ['scanoria', 'linux'] })
    expect(await runnerLabelsFor(db.pool, project, 'forgejo')).toEqual(['scanoria', 'linux'])
    expect(await runnerLabelsFor(db.pool, project, 'github')).toBeUndefined()
    const wf = renderWorkflow('jobs:\n  scan:\n    runs-on: docker\n', {
      url: 'https://analyse.exemple.test', projectId: project, mode: 'push', clientSha256: null,
      runsOn: (await runnerLabelsFor(db.pool, project, 'forgejo'))!,
    })
    expect(wf).toContain('    runs-on: ["scanoria", "linux"]')
    expect(renderWorkflow('    runs-on: docker\n', { url: 'https://analyse.exemple.test', projectId: project, mode: 'push', clientSha256: null, runsOn: ['BAD LABEL'] }))
      .toContain('runs-on: docker')

    // Retrait : demande unregister-runner, puis retiré et jeton supprimé.
    let forgeCalls = 0
    const removed = await removeRegistration(db.pool, reg!.id, { ...ctx(), removeFromForge: async () => {
      forgeCalls++
    } })
    expect(forgeCalls).toBe(1)
    await finish(removed.requestId!, 'ok')
    await applyRunnerResults(db.pool)
    const after = await db.pool.query<{ status: string, credential_id: string | null }>('SELECT status, credential_id FROM runner_registrations WHERE id = $1', [reg!.id])
    expect(after.rows[0]).toEqual({ status: 'removed', credential_id: null })
    expect(await runnerLabelsFor(db.pool, project, 'forgejo')).toBeUndefined()
  })

  it('Forgejo : forge injoignable = refus enregistré, sans demande au helper', async () => {
    const before = (await requests()).length
    const out = await createRegistration(db.pool, { module_id: 'forgejo-runner', forge_id: forgejo, scope: 'panne', labels: ['scanoria'] }, ctx())
    expect(out).toMatchObject({ requestId: null, registration: { status: 'refused', refused_reason: 'forge-unreachable' } })
    expect((await requests()).length).toBe(before)
    // Un refus se retire sans passer par le helper.
    const r = await removeRegistration(db.pool, out.registration.id, ctx())
    expect(r).toMatchObject({ requestId: null, registration: { status: 'removed' } })
  })

  it('résultats du helper : facturation, forge et autres erreurs', async () => {
    const mk = async (scope: string) => (await createRegistration(db.pool, { module_id: 'forgejo-runner', forge_id: forgejo, scope, labels: ['scanoria'] }, ctx()))
    const a = await mk('res-a')
    const b = await mk('res-b')
    const c = await mk('res-c')
    await finish(a.requestId!, 'error', 'E_RUNNER_BILLING')
    await finish(b.requestId!, 'error', 'E_RUNNER_FORGE')
    await finish(c.requestId!, 'error', 'E_RUNNER_REGISTER')
    expect(await applyRunnerResults(db.pool)).toBe(3)
    const rows = await listRegistrations(db.pool, cfg, 'forgejo-runner')
    const by = (id: string) => rows.find(r => r.id === id)!
    expect(by(a.registration.id)).toMatchObject({ status: 'refused', refused_reason: 'billing-unverified' })
    expect(by(b.registration.id)).toMatchObject({ status: 'refused', refused_reason: 'forge-unreachable' })
    expect(by(c.registration.id)).toMatchObject({ status: 'error', refused_reason: null })
    expect(by(c.registration.id).error).toMatch(/^E_RUNNER_REGISTER/)
    // Désinstallation du module refusée tant qu'un enregistrement reste actif (ici en erreur).
    expect(await activeRunnerRegistrations('forgejo-runner', db.pool)).toBeGreaterThan(0)
    expect(await activeRunnerRegistrations('absent-runner', db.pool)).toBe(0)
  })

  it('créations simultanées : une seule demande au helper, aucun jeton orphelin', async () => {
    const orphans = () => db.pool.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM credentials c WHERE c.kind = 'runner-token'
          AND NOT EXISTS (SELECT 1 FROM runner_registrations r WHERE r.credential_id = c.id)`)
    const before = (await orphans()).rows[0]!.n
    const input = { module_id: 'forgejo-runner', forge_id: forgejo, scope: 'course', labels: ['scanoria'] }
    const out = await Promise.allSettled([createRegistration(db.pool, input, ctx()), createRegistration(db.pool, input, ctx())])
    expect(out.filter(o => o.status === 'fulfilled')).toHaveLength(1)
    expect(out.filter(o => o.status === 'rejected').map(o => (o as PromiseRejectedResult).reason.code)).toEqual(['E_EXISTS'])
    expect((await orphans()).rows[0]!.n).toBe(before)
  })

  it('résultat du helper repris si son traitement échoue', async () => {
    const { requestId } = await createRegistration(db.pool, { module_id: 'forgejo-runner', forge_id: forgejo, scope: 'reprise', labels: ['scanoria'] }, ctx())
    await finish(requestId!, 'ok')
    const failing = { query: async (sql: string, params?: unknown[]) => {
      if (sql.startsWith('UPDATE runner_registrations')) throw new Error('panne')
      return db.pool.query(sql, params as unknown[])
    } } as unknown as typeof db.pool
    await expect(applyRunnerResults(failing)).rejects.toThrow('panne')
    expect(await applyRunnerResults(db.pool)).toBe(1)
    const [r] = (await listRegistrations(db.pool, cfg, 'forgejo-runner')).filter(x => x.scope === 'reprise')
    expect(r!.status).toBe('registered')
  })

  it('GitHub : facturation à accepter, dépôt public refusé, jeton obligatoire, visibilité relue', async () => {
    const input = { module_id: 'github-runner', forge_id: github, scope: 'equipe/prive', labels: ['scanoria'], token: fakeToken() }
    expect(await getBillingAck(db.pool)).toBeNull()
    const refused = await createRegistration(db.pool, input, ctx())
    expect(refused.registration).toMatchObject({ status: 'refused', refused_reason: 'billing-unverified' })

    await expect(acceptBilling(db.pool, ctx().actor, '2020-01-01')).rejects.toBeInstanceOf(RunnerError)
    await acceptBilling(db.pool, ctx().actor, GITHUB_BILLING_VERSION)
    expect(await getBillingAck(db.pool)).toMatchObject({ version: GITHUB_BILLING_VERSION, accepted: true, by: 'admin' })

    visibility.set('equipe/public', 'public')
    const pub = await createRegistration(db.pool, { ...input, scope: 'equipe/public' }, ctx())
    expect(pub.registration).toMatchObject({ status: 'refused', refused_reason: 'public-repository' })
    visibility.set('equipe/panne', 'down')
    const down = await createRegistration(db.pool, { ...input, scope: 'equipe/panne' }, ctx())
    expect(down.registration).toMatchObject({ status: 'refused', refused_reason: 'forge-unreachable' })
    await expect(createRegistration(db.pool, { ...input, token: undefined }, ctx())).rejects.toMatchObject({ code: 'E_VALIDATION' })

    // Refusé puis repris : l'enregistrement accepté remplace le refus.
    const ok = await createRegistration(db.pool, input, ctx())
    expect(ok.registration.status).toBe('pending')
    await finish(ok.requestId!, 'ok')
    await applyRunnerResults(db.pool)

    // Le dépôt devient public : refusé et retiré sans attendre.
    visibility.set('equipe/prive', 'public')
    expect(await recheckVisibility(db.pool, ctx())).toBe(1)
    const unreg = await db.pool.query<{ rid: string }>(`SELECT params->>'registration_id' AS rid FROM helper_requests WHERE type = 'unregister-runner'`)
    expect(unreg.rows.map(r => r.rid)).toContain(ok.registration.id)
    const audit = await db.pool.query<{ action: string }>(`SELECT action FROM audit_log WHERE action = 'runners.refuse'`)
    expect(audit.rowCount).toBe(1)
    const reqId = (await db.pool.query<{ id: string }>(`SELECT id::text FROM helper_requests WHERE type = 'unregister-runner' AND params->>'registration_id' = $1`, [ok.registration.id])).rows[0]!.id
    await finish(reqId, 'ok')
    await applyRunnerResults(db.pool)
    const [row] = (await listRegistrations(db.pool, cfg, 'github-runner')).filter(r => r.id === ok.registration.id)
    expect(row).toMatchObject({ status: 'refused', refused_reason: 'public-repository' })
    expect(await recheckVisibility(db.pool, ctx())).toBe(0)
    // Passe périodique : sans résultat en attente, rien à faire.
    await expect(runnersPass(db.pool, cfg, { force: true, deps: ctx().deps })).resolves.toEqual({ applied: 0, refused: 0 })
  })

  it('routes : administrateur seulement, validation, jeton jamais rendu ni journalisé', async () => {
    expect((await call('/api/runners', 'operator')).status).toBe(403)
    expect((await call('/api/runners?module=BAD!', 'admin')).status).toBe(400)
    const list = await call('/api/runners?module=github-runner', 'admin')
    expect(list.status).toBe(200)
    expect(list.data.github_billing).toMatchObject({ version: GITHUB_BILLING_VERSION, accepted: true })
    expect(list.data.github_billing.sources.length).toBeGreaterThan(1)

    // Forge GitHub simulée : dépôt privé, aucun runner à retirer.
    setForgeTransport(async (url) => {
      const path = new URL(url).pathname
      if (path === '/repos/equipe/route') return new Response(JSON.stringify({ private: true, visibility: 'private' }), { headers: { 'content-type': 'application/json' } })
      if (path === '/repos/equipe/route/actions/runs') return new Response(JSON.stringify({ workflow_runs: [{ id: 9, name: 'ci', status: 'completed', conclusion: 'success' }] }), { headers: { 'content-type': 'application/json' } })
      if (path.endsWith('/actions/runners')) return new Response(JSON.stringify({ total_count: 0, runners: [] }), { headers: { 'content-type': 'application/json' } })
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } })
    })
    const token = fakeToken()
    const body = { module_id: 'github-runner', forge_id: github, scope: 'equipe/route', labels: ['scanoria'], token }
    expect((await call('/api/runners', 'operator', { method: 'POST', json: body })).status).toBe(403)
    expect((await call('/api/runners', 'admin', { method: 'POST', json: { ...body, scope: '../x' } })).status).toBe(400)
    expect((await call('/api/runners', 'admin', { method: 'POST', json: { ...body, labels: ['A B'] } })).status).toBe(400)
    expect((await call('/api/runners', 'admin', { method: 'POST', json: { ...body, extra: 1 } })).status).toBe(400)
    const created = await call('/api/runners', 'admin', { method: 'POST', json: body })
    expect(created.status).toBe(202)
    expect(created.text).not.toContain(token)
    expect((await call('/api/runners', 'admin', { method: 'POST', json: body })).status).toBe(409)
    const all = await call('/api/runners', 'admin')
    expect(all.text).not.toContain(token)
    expect(all.text).not.toMatch(/credential/)
    const audit = await db.pool.query<{ d: string }>(`SELECT details::text AS d FROM audit_log WHERE action LIKE 'runners.%'`)
    for (const r of audit.rows) expect(r.d).not.toContain(token)
    const reqRows = await db.pool.query<{ p: string }>(`SELECT params::text AS p FROM helper_requests WHERE type LIKE '%-runner'`)
    for (const r of reqRows.rows) expect(r.p).not.toContain(token)

    expect((await call('/api/runners/billing', 'admin', { method: 'POST', json: { version: GITHUB_BILLING_VERSION, accept: false } })).status).toBe(400)
    expect((await call('/api/runners/billing', 'operator', { method: 'POST', json: { version: GITHUB_BILLING_VERSION, accept: true } })).status).toBe(403)
    expect((await call('/api/runners/billing', 'admin', { method: 'POST', json: { version: GITHUB_BILLING_VERSION, accept: true } })).status).toBe(200)

    const jobs = await call(`/api/runners/${created.data.registration.id}/jobs`, 'admin')
    expect(jobs.data).toEqual({ jobs: [{ id: '9', name: 'ci', status: 'success', url: null, created_at: null }], error: null })
    expect((await call(`/api/runners/${created.data.registration.id}/jobs`, 'viewer')).status).toBe(403)
    expect((await call('/api/runners/00000000-0000-4000-8000-000000000000/jobs', 'admin')).status).toBe(404)
    expect((await call('/api/runners/00000000-0000-4000-8000-000000000000', 'admin', { method: 'DELETE' })).status).toBe(404)
    expect((await call(`/api/runners/${created.data.registration.id}`, 'operator', { method: 'DELETE' })).status).toBe(403)
    const del = await call(`/api/runners/${created.data.registration.id}`, 'admin', { method: 'DELETE' })
    expect([200, 202]).toContain(del.status)
  })
})
