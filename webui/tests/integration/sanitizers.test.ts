// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.5 (Q7) : fonctions de protection d'un projet : proposées d'après les faux
// positifs, validées par un administrateur humain, transmises à Opengrep.

import { createHash, randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { FUNCTION_KEYWORDS, SANITIZER_CWES, SANITIZER_LANGUAGES, isSanitizerName } from '#shared/sanitizers'
import decision from '../../server/api/sanitizers/[id]/decision.post'
import remove from '../../server/api/sanitizers/[id]/index.delete'
import evidence from '../../server/api/sanitizers/evidence.post'
import list from '../../server/api/sanitizers/index.get'
import create from '../../server/api/sanitizers/index.post'
import { createUser } from '../../server/utils/users'
import { isoDay } from '../../server/findings/exceptions'
import { parseSarif } from '../../server/findings/parse'
import { callName, plannedSanitizers, requestFromConfig, suggestSanitizers, type SanitizerRow } from '../../server/findings/sanitizers'
import { stageRulesets } from '../../server/rulesets/files'
import { SANITIZERS_SLUG } from '../../server/rulesets/store'
import { closePool } from '../../server/utils/db'
import { DATABASE_URL, createTestDatabase, type TestDatabase } from '../helpers/db'

const SAST = new URL('../../../src/rootfs/usr/lib/scanoria/scan-tools/sast/', import.meta.url)

describe('fonctions de protection : noms', () => {
  it('langues et failles : exactement celles des règles de suivi livrées', () => {
    const rules = readFileSync(new URL('rules/opengrep/scanoria-base.yaml', SAST), 'utf8').split(/^(?= {2}- id: )/m).filter(b => b.includes('\n    mode: taint\n'))
    const shipped = new Map<string, Set<string>>()
    for (const r of rules) {
      const cwe = /cwe: "(CWE-\d+)/.exec(r)![1]!
      for (const l of /^ {4}languages: \[([a-z, ]+)\]$/m.exec(r)![1]!.split(', ').filter(l => l !== 'typescript')) shipped.set(l, (shipped.get(l) ?? new Set()).add(cwe))
    }
    expect(Object.fromEntries([...shipped].map(([l, c]) => [l, [...c].sort()]))).toEqual(Object.fromEntries(SANITIZER_LANGUAGES.map(l => [l, [...SANITIZER_CWES[l]].sort()])))
  })

  it('mots réservés : même liste que le runner', () => {
    const py = /KEYWORDS = frozenset\("""([^"]+)"""/.exec(readFileSync(new URL('sast_run.py', SAST), 'utf8'))![1]!
    expect([...FUNCTION_KEYWORDS].sort()).toEqual(py.split(/\s+/).sort())
  })

  it('nom écrit tel quel dans une règle, sinon refusé', () => {
    for (const [l, n] of [['javascript', 'quoteArg'], ['python', 'app.utils.clean'], ['php', 'Outils::nettoie']] as const) expect(isSanitizerName(l, n)).toBe(true)
    for (const [l, n] of [['javascript', 'a(...)'], ['javascript', 'x\n  - pattern: $X'], ['javascript', 'A::b'], ['php', 'a.b'], ['python', 'if'], ['go', 'pkg.func'], ['java', ''], ['java', '$x'], ['java', 'a.b.c.d.e']] as const) expect(isSanitizerName(l, n)).toBe(false)
    expect(callName('php', '$this->clean')).toBe('clean')
    expect(callName('php', 'self::clean')).toBe('clean')
    expect(callName('python', 'self.clean')).toBe('clean')
    expect(callName('javascript', '$.ajax')).toBeNull()
  })

  it('appels lus dans le SARIF, bornés', () => {
    const at = (line: number, calls?: unknown) => ({ kinds: ['step'], location: { physicalLocation: { artifactLocation: { uri: 'a.js' }, region: { startLine: line, snippet: { text: 'v' } } } }, ...(calls ? { properties: { calls } } : {}) })
    const doc = { version: '2.1.0', runs: [{ tool: { driver: { name: 'opengrep', rules: [{ id: 'r' }] } }, results: [{ ruleId: 'r', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'a.js' }, region: { startLine: 3 } } }], codeFlows: [{ threadFlows: [{ locations: [at(1, ['quoteArg', '<b>', 4]), at(3)] }] }] }] }] }
    const flow = parseSarif(doc, { moduleId: 'opengrep', moduleCategories: ['sast'] }).findings[0]!.dataFlow!
    expect(flow.map(s => s.calls)).toEqual([['quoteArg'], undefined])
  })
})

describe.skipIf(!DATABASE_URL)('fonctions de protection : base et API', () => {
  let db: TestDatabase
  let server: Server
  let base: string
  let project: string
  let scans: string
  const users: Record<string, number> = {}
  const q = <R extends object>(sql: string, params: unknown[] = []) => db.pool.query<R>(sql, params)

  async function api<T = SanitizerRow>(role: string, method: string, path: string, body?: unknown, user = role): Promise<{ status: number, body: T }> {
    const r = await fetch(`${base}${path}`, { method, headers: { 'x-test-role': role, 'x-test-user': user, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) })
    return { status: r.status, body: await r.json() as T }
  }
  const input = (over: Record<string, unknown> = {}) => ({ project_id: project, language: 'javascript', cwe: 'CWE-78', function_name: 'quoteArg', reason: 'met entre apostrophes', expires_on: isoDay(30), ...over })

  async function finding(calls: string[], over: Record<string, unknown> = {}): Promise<string> {
    const row = { tool: 'opengrep', path: 'src/a.js', human_label: null, status: 'new', not_applicable: null, cwe: ['CWE-78'], ...over }
    const flow = [{ kind: 'source', path: row.path, line: 1, snippet: 'req.query', calls }, { kind: 'sink', path: row.path, line: 3, snippet: 'v' }]
    return (await q<{ id: string }>(
      `INSERT INTO findings (project_id, tool, rule_id, title, severity, category, fingerprint, path, start_line, status, human_label, not_applicable, cwe, data_flow)
       VALUES ($1, $2, 'r', 't', 'high', 'sast', $3, $4, 3, $5, $6, $7, $8, $9) RETURNING id`,
      [project, row.tool, createHash('sha256').update(randomUUID()).digest('hex'), row.path, row.status, row.human_label, row.not_applicable, row.cwe, JSON.stringify(flow)])).rows[0]!.id
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    process.env.NUXT_DATABASE_URL = db.url
    for (const role of ['viewer', 'operator', 'admin'] as const) users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    users.bot = Number((await createUser(db.pool, { username: 'bot', role: 'admin', password: 'robot-long-password' })).id)
    await q(`UPDATE users SET kind = 'bot' WHERE id = $1`, [users.bot])
    project = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('un', 'un', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`)).rows[0]!.id
    scans = await mkdtemp(join(tmpdir(), 'sanitizers-'))
    await mkdir(join(scans, 'jobs', 'tmp'), { recursive: true })
    await mkdir(join(scans, 'jobs', 'rulesets'), { recursive: true })
    const app = createApp()
    app.use(defineEventHandler((event) => {
      const name = getHeader(event, 'x-test-user')!
      event.context.auth = { user: { id: users[name]!, username: name, displayName: null, role: getHeader(event, 'x-test-role') as 'admin', locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/s', list)
    router.post('/s', create)
    router.post('/s/evidence', evidence)
    router.post('/s/:id/decision', decision)
    router.delete('/s/:id', remove)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  })
  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
    if (scans) await rm(scans, { recursive: true, force: true })
  })
  beforeEach(async () => {
    await q('DELETE FROM project_sanitizers')
    await q('DELETE FROM findings')
  })

  it('proposée après deux faux positifs, jamais si un vrai défaut passe par elle', async () => {
    const fp = { human_label: 'false-positive', status: 'false-positive' }
    await finding(['quoteArg'], fp)
    expect(await suggestSanitizers(db.pool, project)).toEqual([])
    await finding(['u.quoteArg', 'JSON.parse'], fp)
    await finding(['quoteArg'])
    await finding(['quoteArg'], { not_applicable: 'project-sanitizer' })
    await finding(['quoteArg'], { path: 'a.py' })
    expect(await suggestSanitizers(db.pool, project)).toEqual([expect.objectContaining({ language: 'javascript', cwe: 'CWE-78', function_name: 'quoteArg', false_positive: 2, real: 0, open: 1 })])
    await finding(['quoteArg'], { human_label: 'real', status: 'confirmed' })
    expect(await suggestSanitizers(db.pool, project)).toEqual([])
    const e = (await api<{ real: number, examples: { label: string }[] }>('operator', 'POST', '/s/evidence', { project_id: project, language: 'javascript', cwe: 'CWE-78', function_name: 'quoteArg' })).body
    expect(e.real).toBe(1)
    expect(e.examples[0]!.label).toBe('real')
  })

  it('administrateur : validée ; opérateur et compte non humain : demandée ; lecteur : refusé', async () => {
    expect((await api('viewer', 'POST', '/s', input())).status).toBe(403)
    const asked = await api('operator', 'POST', '/s', input())
    expect([asked.status, asked.body.status]).toEqual([201, 'requested'])
    expect((await api('admin', 'POST', '/s', input())).status).toBe(409)
    expect((await api('admin', 'POST', '/s', input({ function_name: 'escape' }))).body).toMatchObject({ status: 'approved', decided_by: 'admin' })
    expect((await api('admin', 'POST', '/s', input({ function_name: 'autre' }), 'bot')).body.status).toBe('requested')
    for (const bad of [{ cwe: 'CWE-98' }, { function_name: 'a b' }, { expires_on: isoDay(-1) }, { expires_on: isoDay(400) }]) expect((await api('admin', 'POST', '/s', input({ function_name: 'x', ...bad }))).status).toBe(400)
    const path = `/s/${asked.body.id}/decision`
    expect((await api('operator', 'POST', path, { decision: 'approved', reason: 'vue' })).status).toBe(403)
    expect((await api('admin', 'POST', path, { decision: 'approved', reason: 'vue' }, 'bot')).status).toBe(403)
    expect((await api('admin', 'POST', path, { decision: 'approved', reason: 'vue' })).body.status).toBe('approved')
    expect((await api('admin', 'POST', path, { decision: 'refused', reason: 'non' })).status).toBe(404)
    expect((await q<{ n: number }>(`SELECT count(*)::int AS n FROM audit_log WHERE action LIKE 'sanitizer.%' AND outcome = 'denied'`)).rows[0]!.n).toBeGreaterThan(0)
  })

  it('retrait : les résultats annotés reviennent ; un opérateur ne retire que sa demande', async () => {
    const f = await finding(['quoteArg'], { not_applicable: 'project-sanitizer' })
    const { id } = (await api('admin', 'POST', '/s', input())).body
    expect((await api('operator', 'DELETE', `/s/${id}`)).status).toBe(403)
    expect((await api('admin', 'DELETE', `/s/${id}`)).status).toBe(200)
    expect((await q<{ not_applicable: string | null }>('SELECT not_applicable FROM findings WHERE id = $1', [f])).rows[0]!.not_applicable).toBeNull()
    const mine = (await api('operator', 'POST', '/s', input())).body
    expect((await api('operator', 'DELETE', `/s/${mine.id}`)).status).toBe(200)
    expect((await api<{ items: unknown[] }>('viewer', 'GET', `/s?project_id=${project}`)).body.items).toEqual([])
  })

  it('.scanoria.yml : une demande, jamais refaite une fois jugée', async () => {
    const entry = [{ language: 'python' as const, cwe: 'CWE-89', function: 'clean', reason: 'liste fermée' }]
    expect(await requestFromConfig(db.pool, project, entry, '.scanoria.yml @ abc', isoDay())).toBe(1)
    const row = (await api<{ items: SanitizerRow[] }>('viewer', 'GET', '/s')).body.items[0]!
    expect(row).toMatchObject({ status: 'requested', requested_via: '.scanoria.yml @ abc', requested_by: null, expires_on: isoDay(180) })
    await api('admin', 'POST', `/s/${row.id}/decision`, { decision: 'refused', reason: 'ne protège pas' })
    expect(await requestFromConfig(db.pool, project, entry, '.scanoria.yml @ def', isoDay())).toBe(0)
  })

  it('transmises au runner : validées et en cours seulement, contenu stable et rangé', async () => {
    expect(await plannedSanitizers(db.pool, project, [])).toBeNull()
    await api('operator', 'POST', '/s', input({ function_name: 'attente' }))
    await api('admin', 'POST', '/s', input())
    await api('admin', 'POST', '/s', input({ language: 'python', cwe: 'CWE-22', function_name: 'os.basename' }))
    const old = (await api('admin', 'POST', '/s', input({ function_name: 'vieille' }))).body
    await q('UPDATE project_sanitizers SET expires_on = current_date - 1 WHERE id = $1', [old.id])
    const set = (await plannedSanitizers(db.pool, project, []))!
    expect(await plannedSanitizers(db.pool, project, [])).toEqual(set)
    expect(await stageRulesets(db.pool, scans, [{ rulesets: [set] }])).toEqual([])
    expect(await readFile(join(scans, 'jobs', 'rulesets', set.sha256), 'utf8')).toBe(`rules: []\n${SANITIZERS_SLUG}:\n  - javascript CWE-78 quoteArg\n  - python CWE-22 os.basename\n`)
    expect(await stageRulesets(db.pool, scans, [{ rulesets: [{ ...set, sha256: '0'.repeat(64) }] }])).toEqual([`${SANITIZERS_SLUG}@1`])
    const full = Array.from({ length: 16 }, (_, i) => ({ slug: `r${i}`, engine: 'opengrep' as const, version: 1, sha256: set.sha256 }))
    expect(await plannedSanitizers(db.pool, project, full)).toBeNull()
    // Échue, elle peut être déclarée de nouveau.
    expect((await api('admin', 'POST', '/s', input({ function_name: 'vieille' }))).status).toBe(201)
  })
})
