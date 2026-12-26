// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.14 (Q10) : preuve croisée. Route servie par une adresse, route qui
// contient une ligne, lien prouvé ou probable, effet sur la liste.

import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import type { Endpoint } from '../../shared/proofs'
import type { SurfaceRoute } from '../../server/surface/parse'
import { enclosingRoutes, findingProofs, matchByRoute, proofOverview, recordProofs, routesFor, type CodeFinding, type OnlineFinding } from '../../server/findings/proofs'
import { parseSarif } from '../../server/findings/parse'
import { listFindings } from '../../server/findings/triage'
import { hashPassword } from '../../server/utils/password'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const route = (method: string, path: string, line = 1, file = 'app.js', language: SurfaceRoute['language'] = 'javascript') =>
  ({ method, path, framework: 'express', language, auth: undefined, file, line }) as SurfaceRoute
const at = (path: string, extra: Partial<Endpoint> = {}): Endpoint => ({ method: 'GET', path, param: null, observed: true, ...extra })
const paths = (r: { routes: SurfaceRoute[] }) => r.routes.map(x => x.path)

describe('routes', () => {
  const routes = [route('GET', '/search'), route('POST', '/search', 5), route('GET', '/users/:id', 9), route('GET', '/users/me', 12), route('GET', '/files/*', 15), route('ANY', '/api/<int:id>/edit', 20)]
  it('choisit la route la plus précise, méthode comprise', () => {
    expect(routesFor(routes, at('/search'))).toEqual({ routes: [routes[0]], exact: true })
    expect(routesFor(routes, at('/search', { method: 'POST' })).routes).toEqual([routes[1]])
    expect(routesFor(routes, at('/search', { method: null })).routes).toHaveLength(2)
    expect(paths(routesFor(routes, at('/users/me')))).toEqual(['/users/me'])
    expect(paths(routesFor(routes, at('/users/42')))).toEqual(['/users/:id'])
    expect(paths(routesFor(routes, at('/files/a/b')))).toEqual(['/files/*'])
    expect(paths(routesFor(routes, at('/api/3/edit', { method: 'DELETE' })))).toEqual(['/api/<int:id>/edit'])
    expect(paths(routesFor(routes, at('/%zz')))).toEqual([])
  })
  it('un préfixe inconnu du code n’est jamais exact ; celui de l’adresse déclarée, si', () => {
    expect(routesFor(routes, at('/v1/search'))).toEqual({ routes: [routes[0]], exact: false })
    expect(routesFor(routes, at('/v1/search'), '/v1/').exact).toBe(true)
    // Une route toute variable ne prouve rien sous un préfixe inconnu.
    expect(routesFor([route('GET', '/:id')], at('/a/b')).routes).toEqual([])
    expect(routesFor([route('GET', '/')], at('/')).exact).toBe(true)
  })
  it('range une ligne dans la fonction de sa route', () => {
    const py = [route('GET', '/a', 4, 'v.py', 'python'), route('GET', '/b', 5, 'v.py', 'python'), route('GET', '/c', 20, 'v.py', 'python')]
    expect(enclosingRoutes(py, 'v.py', 8).map(r => r.path)).toEqual(['/b', '/a'])
    expect(enclosingRoutes(py, 'v.py', 25).map(r => r.path)).toEqual(['/c'])
    expect(enclosingRoutes(py, 'v.py', 2)).toEqual([])
    expect(enclosingRoutes([route('GET', '/a', 4), route('GET', '/b', 5)], 'app.js', 5).map(r => r.path)).toEqual(['/b'])
  })
})

describe('rapprochement', () => {
  const routes = [route('GET', '/search', 10), route('GET', '/other', 30)]
  const code = (o: Partial<CodeFinding> = {}): CodeFinding => ({ id: 'c1', cwe: ['CWE-89'], path: 'app.js', start_line: 14, snippet: 'db.query("…" + req.query.q)', data_flow: [{ path: 'app.js', line: 12, snippet: 'const q = req.query.q' }], entry_files: [], ...o })
  const online = (o: Partial<OnlineFinding> = {}): OnlineFinding => ({ id: 'o1', cwe: ['CWE-89'], endpoint: at('/search', { param: 'q' }), confirmed: false, unconfirmed_ai: false, base_path: '/', ...o })
  const level = (c: CodeFinding[], o: OnlineFinding) => matchByRoute(c, [o], routes).map(r => `${r.finding_id}:${r.level}:${r.basis}`)

  it('prouvé : même route, même faille, même champ', () => {
    expect(level([code()], online())).toEqual(['c1:proven:route'])
    expect(matchByRoute([code()], [online()], routes)[0]!.route).toEqual({ method: 'GET', path: '/search', file: 'app.js', line: 10 })
  })
  it('probable : champ non lu ici, préfixe inconnu, ou fichier importé', () => {
    expect(level([code()], online({ endpoint: at('/search', { param: 'page' }) }))).toEqual(['c1:probable:route'])
    expect(level([code()], online({ endpoint: at('/x/search', { param: 'q' }) }))).toEqual(['c1:probable:route'])
    expect(level([code({ path: 'db.js', data_flow: null, entry_files: ['app.js'] })], online())).toEqual(['c1:probable:import'])
  })
  it('probable au plus : champ inconnu, donnée non suivie, route attrape-tout, IA non confirmée', () => {
    const probable = ['c1:probable:route']
    expect(level([code()], online({ endpoint: at('/search') }))).toEqual(probable)
    expect(level([code({ data_flow: null })], online())).toEqual(probable)
    expect(level([code({ data_flow: null, snippet: 'db.query("… WHERE q = 5")' })], online())).toEqual(probable)
    expect(level([code()], online({ unconfirmed_ai: true }))).toEqual(probable)
    expect(matchByRoute([code()], [online({ endpoint: at('/files/admin', { param: 'q' }) })], [route('GET', '/files/*', 10)])[0]!.level).toBe('probable')
  })
  it('la donnée compte plus que l’endroit du défaut', () => {
    const flow = [{ path: 'app.js', line: 12, snippet: 'const q = req.query.q' }, { path: 'db.js', line: 3, snippet: 'run(sql)' }]
    expect(level([code({ path: 'db.js', start_line: 3, snippet: 'run(sql)', data_flow: flow })], online())).toEqual(['c1:proven:route'])
  })
  it('aucun lien : autre faille, autre route, constat incertain', () => {
    expect(level([code({ cwe: ['CWE-79'] })], online())).toEqual([])
    expect(level([code({ data_flow: null, start_line: 33, entry_files: ['app.js'] })], online())).toEqual([])
    const weak = online({ endpoint: at('/search', { param: 'q', observed: false }) })
    expect(level([code()], weak)).toEqual([])
    expect(level([code()], { ...weak, confirmed: true })).toEqual(['c1:probable:route'])
    expect(level([code()], online({ endpoint: null }))).toEqual([])
  })
  it('reste borné sur un projet très chargé', () => {
    const many = Array.from({ length: 5000 }, (_, i) => code({ id: `c${i}`, start_line: 11 + (i % 18) }))
    const start = performance.now()
    matchByRoute(many, Array.from({ length: 2000 }, (_, i) => online({ id: `o${i}` })), Array.from({ length: 400 }, (_, i) => route('GET', i ? `/r${i}` : '/search', i ? 100 + i : 10)))
    expect(performance.now() - start).toBeLessThan(5000)
  })
})

describe('lecture du SARIF', () => {
  const parse = (endpoint: unknown, moduleCategories = ['dast'], external = false) => parseSarif({ version: '2.1.0', runs: [{
    tool: { driver: { name: 'x', rules: [{ id: 'r', properties: { tags: ['CWE-89'] } }] } },
    results: [{ ruleId: 'r', message: { text: 'm' }, properties: { 'scanoria/endpoint': endpoint } }],
  }] }, { moduleId: 'zap', moduleCategories, ...(external ? { external: true } : {}) } as Parameters<typeof parseSarif>[1]).findings[0]!.endpoint
  it('garde une route bien formée, jamais un paramètre d’URL', () => {
    expect(parse({ method: 'GET', path: '/a', param: 'q', observed: true })).toEqual({ method: 'GET', path: '/a', param: 'q', observed: true })
    expect(parse({ method: 'get x', path: '/a', param: 'a\nb', observed: 'oui' })).toEqual({ method: null, path: '/a', param: null, observed: false })
    for (const bad of [null, 'x', { path: 'a' }, { path: '/a?token=1' }, { path: '/a b' }, { path: '/a\u0000' }]) expect(parse(bad)).toBeUndefined()
  })
  it('l’ignore hors d’un test dynamique ou venue d’un document externe', () => {
    expect(parse({ path: '/a', observed: true }, ['sast'])).toBeUndefined()
    expect(parse({ path: '/a', observed: true }, ['dast'], true)).toBeUndefined()
  })
})

describe.skipIf(!DATABASE_URL)('preuves (PostgreSQL)', () => {
  let db: TestDatabase
  let shop: string
  let codeScan: string
  let dastScan: string
  let target: string
  const SHA = 'a'.repeat(40)
  const one = async (sql: string, params: unknown[] = []) => (await db.pool.query<{ id: string }>(sql, params)).rows[0]!.id
  const project = (slug: string) => one(
    `INSERT INTO projects (slug, name, source_kind, repo_url, default_branch, profile_id, gate_id)
     VALUES ($1, $1, 'git', 'https://forge.exemple.test/' || $1, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [slug])
  async function finding(extra: Record<string, unknown> = {}, projectId = shop) {
    const row: Record<string, unknown> = { tool: 'opengrep', rule_id: 'sql', category: 'sast', severity: 'medium', title: 'Injection SQL', path: 'app.js', start_line: 14, cwe: ['CWE-89'], snippet: 'db.query("a" + req.query.q)', data_flow: JSON.stringify([{ kind: 'source', path: 'app.js', line: 12, snippet: 'const q = req.query.q' }]), last_scan_id: codeScan, last_commit: SHA, ...extra }
    const cols = Object.keys(row)
    return one(`INSERT INTO findings (project_id, fingerprint, ${cols.join(', ')}) VALUES ($1, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`, [projectId, ...cols.map(c => row[c])])
  }
  const dast = (extra: Record<string, unknown> = {}) => finding({ tool: 'zap', rule_id: 'zap/40018', category: 'dast', severity: 'high', title: 'SQL Injection', path: 'search', start_line: null, snippet: null, data_flow: null, last_scan_id: dastScan, endpoint: JSON.stringify(at('/search', { param: 'q' })), ...extra })
  const list = async (filter = {}) => (await listFindings(db.pool, { limit: 50, offset: 0, project_id: shop, ...filter } as Parameters<typeof listFindings>[1])).items

  beforeAll(async () => {
    db = await createTestDatabase()
    shop = await project('shop')
    const user = await one(`INSERT INTO users (username, password_hash, role) VALUES ('admin', $1, 'admin') RETURNING id`, [await hashPassword('mot-de-passe-de-test')])
    target = await one(`INSERT INTO dast_targets (project_id, name, url, owner, attestation, attested_by, addresses, state)
      VALUES ($1, 'portail', 'https://portail.exemple.test/', 'Équipe', 'Autorisé par le propriétaire.', $2, '{192.0.2.10}'::inet[], 'active') RETURNING id`, [shop, user])
    codeScan = await one(`INSERT INTO scans (project_id, number, ref, commit_sha, trigger, status, priority, profile_id, gate_id) VALUES ($1, 1, 'main', $2, 'manual', 'done', 0, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [shop, SHA])
    dastScan = await one(`INSERT INTO scans (project_id, number, ref, trigger, status, dast_target_id, dast_mode, finished_at, priority, profile_id, gate_id) VALUES ($1, 2, 'main', 'dast', 'done', $2, 'active', now(), 0, (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [shop, target])
    await db.pool.query('INSERT INTO attack_surfaces (project_id, commit_sha, data) VALUES ($1, $2, $3)', [shop, SHA, JSON.stringify({ version: 1, scan_id: codeScan, routes: [route('GET', '/search', 10)] })])
  })
  afterAll(() => db?.drop())

  it('relie, met en tête, garde visible, puis oublie un constat fermé', async () => {
    const code = await finding({ severity: 'low' })
    const worse = await finding({ severity: 'high', path: 'x.js', cwe: ['CWE-327'], title: 'Chiffrement faible' })
    const online = await dast()
    expect((await list({ view: 'todo' })).map(f => f.id)).toEqual(expect.not.arrayContaining([code]))
    expect(await recordProofs(db.pool, { projectId: shop })).toBe(1)

    const items = await list({ view: 'todo', category: 'sast' })
    expect(items.map(f => [f.id, f.proof])).toEqual([[code, 'proven'], [worse, null]])
    expect((await list({ proof: 'proven' })).map(f => f.id)).toEqual([code])
    expect((await list({ proof: 'any' })).map(f => f.id)).toEqual([code])
    expect(await list({ proof: 'probable' })).toEqual([])

    const [p] = await findingProofs(db.pool, code)
    expect(p).toMatchObject({ level: 'proven', basis: 'route', route: { path: '/search', line: 10 }, code: { id: code }, online: { id: online, tool: 'zap', endpoint: { param: 'q' }, application: { id: target, name: 'portail' } } })
    expect(await findingProofs(db.pool, online)).toEqual([p])

    // Le défaut du code traité perd sa pastille sans attendre une analyse.
    await db.pool.query(`UPDATE findings SET status = 'false-positive' WHERE id = $1`, [code])
    expect(await list({ proof: 'any' })).toEqual([])
    expect((await list({ category: 'sast' })).every(f => !f.proof)).toBe(true)
    await db.pool.query(`UPDATE findings SET status = 'new' WHERE id = $1`, [code])
    // Constat d'IA : preuve seulement après confirmation par une personne.
    await db.pool.query(`UPDATE findings SET origin = 'ai' WHERE id = $1`, [online])
    await recordProofs(db.pool, { projectId: shop })
    expect((await findingProofs(db.pool, code))[0]!.level).toBe('probable')

    await db.pool.query(`UPDATE findings SET status = 'false-positive' WHERE id = $1`, [online])
    expect((await list({ category: 'sast' })).map(f => f.proof)).toEqual([null, null])
    expect(await findingProofs(db.pool, code)).toEqual([])
    expect((await proofOverview(db.pool, shop)).items).toEqual([])
    await recordProofs(db.pool, { projectId: shop })
    expect((await db.pool.query('SELECT 1 FROM finding_proofs')).rowCount).toBe(0)
  })

  it('relie une CVE de composant à laquelle l’application a répondu', async () => {
    const dep = await finding({ tool: 'trivy', rule_id: 'CVE-2026-0001', category: 'sca', cwe: [], vuln_ids: ['CVE-2026-0001'], path: 'package-lock.json', package: JSON.stringify({ name: 'demo', version: '1.0.0', fixed: ['1.0.1'] }) })
    await dast({ tool: 'nuclei', rule_id: 'nuclei/CVE-2026-0001', cwe: [], vuln_ids: ['CVE-2026-0001'], endpoint: JSON.stringify(at('/')) })
    await recordProofs(db.pool, { projectId: shop })
    expect(await findingProofs(db.pool, dep)).toMatchObject([{ level: 'proven', basis: 'cve', route: null }])
  })

  it('dit par projet ce qui empêche de prouver', async () => {
    const blocker = async (id = shop) => (await proofOverview(db.pool, id)).projects[0]?.blocker
    expect(await blocker()).toBe('never-reached')
    await db.pool.query(`INSERT INTO dast_access (scan_id, module_id, state, detail) VALUES ($1, 'zap', 'blocked', '{}')`, [dastScan])
    expect(await blocker()).toBe('never-reached')
    await db.pool.query(`UPDATE dast_access SET state = 'reached'; UPDATE scans SET dast_mode = 'passive' WHERE dast_target_id IS NOT NULL`)
    expect(await blocker()).toBe('passive-only')
    await db.pool.query(`UPDATE scans SET dast_mode = 'active' WHERE dast_target_id IS NOT NULL`)
    expect(await blocker()).toBeNull()
    await db.pool.query(`UPDATE attack_surfaces SET data = '{"routes": []}'`)
    expect(await blocker()).toBe('no-routes')
    const lone = await project('seul')
    await finding({ last_scan_id: null }, lone)
    expect(await blocker(lone)).toBe('no-application')
    expect((await proofOverview(db.pool, null)).projects.map(p => p.project_name).sort((a, b) => a.localeCompare(b))).toEqual(['seul', 'shop'])
  })

  it('ne lève jamais', async () => {
    expect(await recordProofs(db.pool, { projectId: 'pas-un-uuid' })).toBe(0)
  })
})
