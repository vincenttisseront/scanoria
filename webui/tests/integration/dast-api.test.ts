// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Routes /api/dast/targets (0.10, chantier A, § 6.5, contrat 49) contre un vrai
// PostgreSQL 16, par la console complète (middlewares d'authentification et de
// jeton d'API) : une personne admin seulement déclare ou change une cible ;
// opérateur et lecteur lisent ; un jeton d'API n'atteint jamais ces routes ;
// l'authentification de la cible n'est jamais rendue ; mode actif confirmé et
// audité ; lancement d'une analyse passive par un opérateur, active par un
// admin seulement ; erreurs traduites en codes HTTP.

import { randomBytes, randomUUID } from 'node:crypto'
import { readdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'

describe.skipIf(!DATABASE_URL)('routes des cibles DAST (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let operator: Client
  let viewer: Client
  let projectId: string
  let otherProject: string
  const cookie = `session=${randomBytes(16).toString('hex')}`

  const body = (over: Record<string, unknown> = {}) => ({
    name: `recette-${randomBytes(3).toString('hex')}`, url: 'https://recette.exemple.test/', owner: 'Équipe recette',
    attestation: 'Le propriétaire autorise les analyses passives et actives.', kind: 'permanent', project_id: projectId,
    ...over,
  })
  const pin = (id: string) => h.db.pool.query(`UPDATE dast_targets SET addresses = '{198.51.100.20}'::inet[] WHERE id = $1`, [id])
  const requestsOf = async (type: string) => {
    const dir = join(h.root, 'requests', 'incoming')
    const out: Record<string, unknown>[] = []
    for (const f of (await readdir(dir)).sort((a, b) => a.localeCompare(b))) {
      const r = JSON.parse(await readFile(join(dir, f), 'utf8')) as Record<string, unknown>
      if (r.type === type) out.push(r)
    }
    return out
  }

  beforeAll(async () => {
    h = await startHarness('dast-api')
    admin = await h.login('dadmin', 'admin')
    operator = await h.login('doperator', 'operator')
    viewer = await h.login('dviewer', 'viewer')
    const mk = async (slug: string) => (await h.db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
       VALUES ($1, $1, 'git', 'https://forge.exemple.test/exemple/' || $1 || '.git', 'main',
               (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`, [slug])).rows[0]!.id
    projectId = await mk('dast-api')
    otherProject = await mk('dast-api-autre')
  })
  afterAll(async () => {
    await h?.close()
  })

  it('création : admin seulement, authentification chiffrée et jamais rendue, demande de résolution déposée', async () => {
    expect((await h.call('/api/dast/targets', { method: 'POST', client: operator, json: body() })).status).toBe(403)
    expect((await h.call('/api/dast/targets', { method: 'POST', client: viewer, json: body() })).status).toBe(403)
    expect((await h.call('/api/dast/targets', { method: 'POST', json: body() })).status).toBe(401)
    // Attestation obligatoire, URL avec identifiants refusée, en-tête interdit refusé.
    expect((await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body({ attestation: '' }) })).status).toBe(400)
    expect((await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body({ url: 'https://a:b@recette.exemple.test/' }) })).status).toBe(400)
    expect((await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body({ auth: { header: 'Host', value: 'x' } }) })).status).toBe(400)

    const r = await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body({ name: 'recette-api', auth: { header: 'Cookie', value: cookie } }) })
    expect(r.status).toBe(202)
    expect(r.data.target).toMatchObject({ name: 'recette-api', mode: 'passive', state: 'active', project_id: projectId })
    expect(r.data.request_id).toEqual(expect.any(String))
    expect(r.text).not.toContain(cookie)
    const reqs = await requestsOf('resolve-dast-target')
    expect(reqs.some(q => (q.params as { target_id: string }).target_id === r.data.target.id)).toBe(true)
    expect(JSON.stringify(reqs)).not.toContain(cookie)
    // Nom déjà pris.
    expect((await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body({ name: 'recette-api' }) })).status).toBe(409)
  })

  it('lecture : lecteur et opérateur lisent, filtre par projet, cible inconnue en 404, aucun secret', async () => {
    const list = await h.call(`/api/dast/targets?project_id=${projectId}`, { client: viewer })
    expect(list.status).toBe(200)
    const t = (list.data.targets as { name: string, id: string }[]).find(x => x.name === 'recette-api')!
    expect(t).toBeDefined()
    expect(list.text).not.toContain(cookie)
    expect((await h.call(`/api/dast/targets?project_id=${otherProject}`, { client: operator })).data.targets).toEqual([])
    const one = await h.call(`/api/dast/targets/${t.id}`, { client: viewer })
    expect(one.status).toBe(200)
    expect(one.text).not.toContain(cookie)
    expect((await h.call(`/api/dast/targets/${randomUUID()}`, { client: viewer })).status).toBe(404)
    expect((await h.call('/api/dast/targets?project_id=x', { client: viewer })).status).toBe(400)
  })

  it('mode actif : confirmation admin sur l’URL exacte et les adresses épinglées, audit, retour au passif', async () => {
    const t = (await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body() })).data.target as { id: string, url: string }
    const confirm = { confirm: true, url: t.url }
    expect((await h.call(`/api/dast/targets/${t.id}/active`, { method: 'POST', client: operator, json: confirm })).status).toBe(403)
    // Adresses pas encore épinglées par le helper.
    expect((await h.call(`/api/dast/targets/${t.id}/active`, { method: 'POST', client: admin, json: confirm })).status).toBe(409)
    await pin(t.id)
    expect((await h.call(`/api/dast/targets/${t.id}/active`, { method: 'POST', client: admin, json: { confirm: false, url: t.url } })).status).toBe(400)
    const changed = await h.call(`/api/dast/targets/${t.id}/active`, { method: 'POST', client: admin, json: { confirm: true, url: 'https://autre.exemple.test/' } })
    expect(changed.status).toBe(409)
    expect(changed.data).toMatchObject({ data: { reason: 'target-changed' } })
    const ok = await h.call(`/api/dast/targets/${t.id}/active`, { method: 'POST', client: admin, json: confirm })
    expect(ok.status).toBe(202)
    expect(ok.data.target).toMatchObject({ mode: 'active' })
    const audit = await h.db.pool.query<{ details: { url: string, addresses: string[] } }>(
      `SELECT details FROM audit_log WHERE action = 'dast.target.active.confirm' AND target_id = $1`, [t.id])
    expect(audit.rows[0]?.details).toMatchObject({ url: t.url, addresses: ['198.51.100.20'] })
    const back = await h.call(`/api/dast/targets/${t.id}/active`, { method: 'DELETE', client: admin })
    expect(back.status).toBe(202)
    expect(back.data.target).toMatchObject({ mode: 'passive' })
  })

  it('état, nouvelle résolution, authentification remplacée puis effacée, retrait', async () => {
    const t = (await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body() })).data.target as { id: string }
    expect((await h.call(`/api/dast/targets/${t.id}/state`, { method: 'POST', client: operator, json: { state: 'suspended' } })).status).toBe(403)
    expect((await h.call(`/api/dast/targets/${t.id}/state`, { method: 'POST', client: admin, json: { state: 'removed' } })).status).toBe(400)
    const s = await h.call(`/api/dast/targets/${t.id}/state`, { method: 'POST', client: admin, json: { state: 'suspended' } })
    expect(s.status).toBe(202)
    expect(s.data.target).toMatchObject({ state: 'suspended' })
    expect((await h.call(`/api/dast/targets/${t.id}/state`, { method: 'POST', client: admin, json: { state: 'active' } })).status).toBe(202)

    const res = await h.call(`/api/dast/targets/${t.id}/resolve`, { method: 'POST', client: admin, json: { accept_change: true } })
    expect(res.status).toBe(202)
    expect((await requestsOf('resolve-dast-target')).some(q => (q.params as { accept_change?: boolean }).accept_change === true)).toBe(true)

    const secret = `Bearer ${randomBytes(12).toString('hex')}`
    const put = await h.call(`/api/dast/targets/${t.id}/auth`, { method: 'PUT', client: admin, json: { auth: { header: 'Authorization', value: secret } } })
    expect(put.status).toBe(200)
    expect(put.text).not.toContain(secret)
    expect(put.data.target.auth).toMatchObject({ header: 'Authorization' })
    const cleared = await h.call(`/api/dast/targets/${t.id}/auth`, { method: 'PUT', client: admin, json: { auth: null } })
    expect(cleared.data.target.auth).toBeNull()

    expect((await h.call(`/api/dast/targets/${t.id}`, { method: 'DELETE', client: operator })).status).toBe(403)
    const del = await h.call(`/api/dast/targets/${t.id}`, { method: 'DELETE', client: admin })
    expect(del.status).toBe(202)
    expect(del.data.target).toMatchObject({ state: 'removed' })
    expect((await h.call(`/api/dast/targets/${t.id}/state`, { method: 'POST', client: admin, json: { state: 'active' } })).status).toBe(404)
    const withRemoved = await h.call(`/api/dast/targets?include_removed=true&project_id=${projectId}`, { client: viewer })
    expect((withRemoved.data.targets as { id: string }[]).some(x => x.id === t.id)).toBe(true)
    expect((await h.call(`/api/dast/targets/${randomUUID()}`, { method: 'DELETE', client: admin })).status).toBe(404)
  })

  it('analyse : passive par un opérateur, active par un admin seulement, cible d’un autre projet refusée', async () => {
    const t = (await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body() })).data.target as { id: string, url: string }
    await pin(t.id)
    expect((await h.call(`/api/dast/targets/${t.id}/scans`, { method: 'POST', client: viewer, json: {} })).status).toBe(403)
    const scan = await h.call(`/api/dast/targets/${t.id}/scans`, { method: 'POST', client: operator, json: {} })
    expect(scan.status).toBe(202)
    expect(scan.data.url).toBe(`/scans/${scan.data.scan_id}`)
    const row = (await h.db.pool.query<{ trigger: string, dast_target_id: string, dast_mode: string, ref: string }>(
      'SELECT trigger, dast_target_id::text, dast_mode, ref FROM scans WHERE id = $1', [scan.data.scan_id])).rows[0]
    expect(row).toEqual({ trigger: 'dast', dast_target_id: t.id, dast_mode: 'passive', ref: 'main' })
    expect((await h.call(`/api/dast/targets/${t.id}/scans`, { method: 'POST', client: operator, json: { mode: 'active' } })).status).toBe(403)
    // Mode actif demandé par un admin sans confirmation de la cible.
    const refused = await h.call(`/api/dast/targets/${t.id}/scans`, { method: 'POST', client: admin, json: { mode: 'active' } })
    expect(refused.status).toBe(409)
    // Cible rattachée à un projet : jamais pour un autre.
    expect((await h.call(`/api/dast/targets/${t.id}/scans`, { method: 'POST', client: operator, json: { project_id: otherProject } })).status).toBe(409)
    expect((await h.call(`/api/dast/targets/${randomUUID()}/scans`, { method: 'POST', client: operator, json: {} })).status).toBe(404)
  })

  it('préparation du lancement (1.1.40) : modules DAST, contraintes, cibles ; lancement avec cible et mode', async () => {
    const cons = { llm_app: false, kinds: ['ephemeral'], created_via: ['recette'], modes: ['active'] }
    await h.setModules({
      version: 1, updated_at: '2026-12-11T08:00:00Z',
      modules: [
        { id: 'zap', version: '2.17.1', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {} },
        { id: 'browser-agent', version: '1.0.1', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {} },
        { id: 'garak', version: '0.17.1', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {} },
        { id: 'nuclei', version: '3.11.1', type: 'scanner', status: 'disabled', enabled: false, installed_at: null, options: {} },
        { id: 'gitleaks', version: '8.30.1', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {} },
      ],
      operations: [], feeds: [],
    }, {
      schema: 1, version: 1, generated_at: '2026-12-11T00:00:00Z', packs: [],
      modules: [
        { id: 'zap', name: 'OWASP ZAP', type: 'scanner', version: '2.17.1', categories: ['dast'], license: { spdx: 'Apache-2.0', restrictions: 'none' }, scan: { inputs: ['repo'], network: 'target' } },
        { id: 'browser-agent', name: 'Agent navigateur Scanoria', type: 'scanner', version: '1.0.1', categories: ['dast'], license: { spdx: 'AGPL-3.0-or-later', restrictions: 'none' }, scan: { inputs: ['repo'], network: 'browser+ai-relay', dast: cons } },
        // Bloc scan.dast mal formé : le plus strict (échec fermé, comme le runner).
        { id: 'garak', name: 'garak', type: 'scanner', version: '0.17.1', categories: ['dast'], license: { spdx: 'Apache-2.0', restrictions: 'none' }, scan: { inputs: ['repo'], network: 'target+ai-relay', dast: { llm_app: true } } },
        { id: 'nuclei', name: 'Nuclei', type: 'scanner', version: '3.11.1', categories: ['dast'], license: { spdx: 'MIT', restrictions: 'none' }, scan: { inputs: ['repo'], network: 'target' } },
        { id: 'gitleaks', name: 'gitleaks', type: 'scanner', version: '8.30.1', categories: ['secrets'], license: { spdx: 'MIT', restrictions: 'none' }, scan: { inputs: ['repo'] } },
      ],
    })
    const url = `/api/projects/${projectId}/dast-readiness`
    expect((await h.call(url, { client: viewer })).status).toBe(403)
    expect((await h.call(`${url}?profile=Pas_un_slug`, { client: operator })).status).toBe(400)
    expect((await h.call(`/api/projects/${randomUUID()}/dast-readiness`, { client: operator })).status).toBe(404)
    // Profil du projet (rapide) : pas de DAST.
    expect((await h.call(url, { client: operator })).data.covers_dast).toBe(false)
    const r = await h.call(`${url}?profile=release`, { client: operator })
    expect(r.status).toBe(200)
    expect(r.data.covers_dast).toBe(true)
    expect(r.data.ai_connector).toBe(false)
    expect(r.data.modules).toEqual([
      { id: 'browser-agent', name: 'Agent navigateur Scanoria', ai: true, constraints: cons },
      { id: 'garak', name: 'garak', ai: true, constraints: { llm_app: true, kinds: [], created_via: [], modes: [] } },
      { id: 'zap', name: 'OWASP ZAP', ai: false, constraints: null },
    ])
    const targets = r.data.targets as { id: string, resolved: boolean, active_confirmed: boolean }[]
    expect(targets.length).toBeGreaterThan(0)
    expect(r.data.default_target_id).toBe(targets[0]!.id)
    expect(r.text).not.toContain(cookie)

    const t = (await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body() })).data.target as { id: string, url: string }
    await pin(t.id)
    const launch = (client: Client, dast: unknown) => h.call(`/api/projects/${projectId}/scans`, { method: 'POST', client, json: { ref: 'main', profile: 'release', dast } })
    // Mode actif : administrateur seulement, et cible confirmée.
    expect((await launch(operator, { target_id: t.id, mode: 'active' })).status).toBe(403)
    const refused = await launch(admin, { target_id: t.id, mode: 'active' })
    expect(refused.status).toBe(409)
    expect(refused.data).toMatchObject({ data: { code: 'E_SCAN_REFUSED', reason: 'mode-not-confirmed' } })
    expect((await h.call(`/api/dast/targets/${t.id}/active`, { method: 'POST', client: admin, json: { confirm: true, url: t.url } })).status).toBe(202)
    const ok = await launch(admin, { target_id: t.id, mode: 'active' })
    expect(ok.status, JSON.stringify(ok.data)).toBe(202)
    const row = (await h.db.pool.query<{ trigger: string, dast_target_id: string, dast_mode: string }>(
      'SELECT trigger, dast_target_id::text, dast_mode FROM scans WHERE id = $1', [ok.data.scan_id])).rows[0]
    expect(row).toEqual({ trigger: 'manual', dast_target_id: t.id, dast_mode: 'active' })
    const passive = await launch(operator, { target_id: t.id, mode: 'passive' })
    expect(passive.status).toBe(202)
    expect((await launch(operator, { target_id: 'x', mode: 'passive' })).status).toBe(400)
    const after = (await h.call(`${url}?profile=release`, { client: operator })).data
    expect(after.project_no_send).toBe(false)
    expect((after.targets as { id: string }[]).find(x => x.id === t.id)).toMatchObject({ resolved: true, active_confirmed: true })
    expect((after.targets as Record<string, unknown>[]).every(x => !('auth' in x))).toBe(true)
    // « Aucune cible » : aucun DAST même si le profil le couvre ; cible explicite sur un profil sans DAST refusée.
    const none = await launch(operator, null)
    expect(none.status).toBe(202)
    expect((await h.db.pool.query('SELECT dast_target_id FROM scans WHERE id = $1', [none.data.scan_id])).rows[0]).toEqual({ dast_target_id: null })
    const rapide = await h.call(`/api/projects/${projectId}/scans`, { method: 'POST', client: operator, json: { ref: 'main', profile: 'rapide', dast: { target_id: t.id, mode: 'passive' } } })
    expect(rapide.status).toBe(409)
    // Rejeu d'une analyse active : administrateur seulement.
    expect((await h.call(`/api/scans/${ok.data.scan_id}/replay`, { method: 'POST', client: operator })).status).toBe(403)
    expect((await h.call(`/api/scans/${passive.data.scan_id}/replay`, { method: 'POST', client: operator })).status).not.toBe(403)
    expect((await h.call(`/api/scans/${ok.data.scan_id}/replay`, { method: 'POST', client: admin })).status).not.toBe(403)
    // Suppression d'un administrateur qui a confirmé un mode actif : la cible revient au passif.
    const other = await h.login('dadmin2', 'admin')
    const t2 = (await h.call('/api/dast/targets', { method: 'POST', client: admin, json: body() })).data.target as { id: string, url: string }
    await pin(t2.id)
    expect((await h.call(`/api/dast/targets/${t2.id}/active`, { method: 'POST', client: other, json: { confirm: true, url: t2.url } })).status).toBe(202)
    const otherId = (await h.db.pool.query<{ id: string }>(`SELECT id FROM users WHERE username = 'dadmin2'`)).rows[0]!.id
    expect((await h.call(`/api/users/${otherId}`, { method: 'DELETE', client: admin })).status).toBeLessThan(300)
    expect((await h.db.pool.query('SELECT mode, active_confirmed_by FROM dast_targets WHERE id = $1', [t2.id])).rows[0]).toEqual({ mode: 'passive', active_confirmed_by: null })
  })

  it('OpenAPI : routes DAST documentées', async () => {
    const doc = await h.call('/api/openapi.json', { client: viewer })
    expect(doc.status).toBe(200)
    expect(Object.keys(doc.data.paths as object)).toEqual(expect.arrayContaining(['/api/dast/targets', '/api/dast/targets/{id}/active']))
  })
})
