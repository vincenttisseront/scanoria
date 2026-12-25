// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Fiabilité mesurée par règle (Q9) : jugements retenus par le déclencheur de la
// migration 054, mesure, mise de côté, API et rôles, sur un vrai PostgreSQL 16.

import { readFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { createApp, createRouter, defineEventHandler, getHeader, toNodeListener } from 'h3'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { DATABASE_URL, MIGRATIONS_DIR, createTestDatabase, type TestDatabase } from '../helpers/db'
import { loadConfig, setConfig } from '../../server/utils/config'
import { closePool } from '../../server/utils/db'
import { createUser } from '../../server/utils/users'
import { applyApprovedAcceptance, listFindings, setFindingStatus, setSecretState } from '../../server/findings/triage'
import { createTriageRule } from '../../server/findings/triage-rules'
import { isoDay } from '../../server/findings/exceptions'
import { findingRuleReliability, ruleReliability } from '../../server/findings/rule-reliability'
import getMeasure from '../../server/api/rule-reliability/index.get'
import getRule from '../../server/api/rule-reliability/rule.get'
import simulate from '../../server/api/rule-reliability/demotions/simulate.post'
import create from '../../server/api/rule-reliability/demotions/index.post'
import remove from '../../server/api/rule-reliability/demotions/[id].delete'
import getFindingRoute from '../../server/api/findings/[id].get'
import type { Role } from '#shared/schemas'

type Rule = { tool: string, rule_id: string, state: string, demotion_id: string | null }

describe.skipIf(!DATABASE_URL)('fiabilité des règles (PostgreSQL réel)', () => {
  let db: TestDatabase
  let server: Server
  let base: string
  let project: string
  let other: string
  const users: Record<string, number> = {}

  const q = <T extends object>(sql: string, params: unknown[] = []) => db.pool.query<T>(sql, params)
  async function finding(values: Record<string, unknown> = {}): Promise<string> {
    const row: Record<string, unknown> = { project_id: project, tool: 'opengrep', rule_id: 'regle-x', category: 'sast', severity: 'high', title: 'Titre', path: 'src/a.py', ...values }
    const cols = Object.keys(row)
    const r = await q<{ id: string }>(
      `INSERT INTO findings (fingerprint, ${cols.join(', ')}) VALUES (encode(sha256(gen_random_uuid()::text::bytea), 'hex'), ${cols.map((_, i) => `$${i + 1}`).join(', ')}) RETURNING id`,
      cols.map(c => row[c]))
    return r.rows[0]!.id
  }
  const label = async (id: string) => (await q<{ human_label: string | null }>('SELECT human_label FROM findings WHERE id = $1', [id])).rows[0]!.human_label
  /** n résultats jugés faux positifs ou vrais. */
  async function judge(n: number, status: 'confirmed' | 'false-positive', values: Record<string, unknown> = {}) {
    for (let i = 0; i < n; i++) await setFindingStatus(db.pool, await finding(values), { status, reason: 'relu' }, users.operator!)
  }
  async function call(path: string, role: Role | null, init: { method?: string, json?: unknown, as?: string } = {}) {
    const headers: Record<string, string> = { ...(role ? { 'x-test-role': role } : {}), ...(init.as ? { 'x-test-user': init.as } : {}), ...(init.json === undefined ? {} : { 'content-type': 'application/json' }) }
    const res = await fetch(`${base}${path}`, { method: init.method ?? 'GET', headers, body: init.json === undefined ? undefined : JSON.stringify(init.json) })
    return { status: res.status, data: await res.json() as Record<string, unknown> }
  }

  beforeAll(async () => {
    db = await createTestDatabase()
    setConfig(loadConfig({ NUXT_DATABASE_URL: db.url }))
    for (const role of ['viewer', 'operator', 'admin'] as const) users[role] = Number((await createUser(db.pool, { username: role, role, password: `${role}-long-password` })).id)
    users.bot = Number((await createUser(db.pool, { username: 'robot', role: 'operator', password: 'robot-long-password' })).id)
    await q(`UPDATE users SET kind = 'bot' WHERE id = $1`, [users.bot])
    const add = async (slug: string) => (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [slug])).rows[0]!.id
    project = await add('un')
    other = await add('deux')
    const app = createApp()
    app.use(defineEventHandler((event) => {
      const role = getHeader(event, 'x-test-role') as Role | undefined
      const name = getHeader(event, 'x-test-user') ?? role
      if (role) event.context.auth = { user: { id: users[name!]!, username: name!, displayName: null, role, locale: 'fr', mustChangePassword: false }, tokenHash: 'x', csrf: 'x' }
    }))
    const router = createRouter()
    router.get('/api/rule-reliability', getMeasure)
    router.get('/api/rule-reliability/rule', getRule)
    router.post('/api/rule-reliability/demotions/simulate', simulate)
    router.post('/api/rule-reliability/demotions', create)
    router.delete('/api/rule-reliability/demotions/:id', remove)
    router.get('/api/findings/:id', getFindingRoute)
    app.use(router)
    server = createServer(toNodeListener(app))
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  })
  afterAll(async () => {
    if (server) await new Promise(resolve => server.close(resolve))
    await closePool()
    await db?.drop()
  })
  beforeEach(async () => {
    await q('DELETE FROM rule_demotions')
    await q('DELETE FROM findings')
    await q('DELETE FROM triage_rules')
  })

  it('jugement : posé par une personne, gardé après correction, retiré si elle se ravise', async () => {
    const f = await finding()
    expect(await label(f)).toBeNull()
    await setFindingStatus(db.pool, f, { status: 'confirmed' }, users.operator!)
    expect(await label(f)).toBe('real')
    await q(`UPDATE findings SET status = 'fixed', status_by = NULL, status_at = now() WHERE id = $1`, [f])
    expect(await label(f)).toBe('real')
    await q(`UPDATE findings SET status = 'new', status_by = NULL, status_at = now() WHERE id = $1`, [f])
    expect(await label(f)).toBe('real')
    await setFindingStatus(db.pool, f, { status: 'false-positive', reason: 'non' }, users.operator!)
    expect(await label(f)).toBe('false-positive')
    await setFindingStatus(db.pool, f, { status: 'new' }, users.operator!)
    expect(await label(f)).toBeNull()
    await applyApprovedAcceptance(db.pool, f, { until: isoDay(5), reason: 'accepté', deciderId: users.admin! })
    expect(await label(f)).toBe('real')
    // Exception levée : le défaut reste réel.
    await setFindingStatus(db.pool, f, { status: 'new' }, users.admin!)
    expect(await label(f)).toBe('real')
  })

  it('jugement : ni compte non humain, ni règle de tri en masse ; secrets et résultats IA compris', async () => {
    const bot = await finding()
    await setFindingStatus(db.pool, bot, { status: 'confirmed' }, users.bot!)
    expect(await label(bot)).toBeNull()
    const bulk = await finding({ rule_id: 'en-masse' })
    await createTriageRule(db.pool, { project_id: project, match: { rule: 'en-masse' }, action: 'false-positive', reason: 'lot', expires_on: isoDay(5) }, { id: users.operator!, username: 'operator', role: 'operator' })
    expect((await q<{ status: string }>('SELECT status FROM findings WHERE id = $1', [bulk])).rows[0]!.status).toBe('false-positive')
    expect(await label(bulk)).toBeNull()
    expect((await ruleReliability(db.pool, null)).rules).toEqual([expect.objectContaining({ rule_id: 'en-masse', bulk_false_positive: 1, false_positive: 0, state: 'learning' })])
    const secret = { category: 'secrets', tool: 'gitleaks', secret_type: 'x', secret_state: 'to-revoke' }
    const [s1, s2, ai] = [await finding(secret), await finding(secret), await finding({ origin: 'ai' })]
    await setSecretState(db.pool, s1, 'revoked', users.operator!)
    await setSecretState(db.pool, s2, 'false-positive', users.operator!)
    await q('UPDATE findings SET ai_confirmed_by = $2, ai_confirmed_at = now() WHERE id = $1', [ai, users.operator])
    expect([await label(s1), await label(s2), await label(ai)]).toEqual(['real', 'false-positive', 'real'])
  })

  it('mesure : états, dépendances par outil seulement, projet', async () => {
    await judge(4, 'false-positive')
    await judge(1, 'confirmed')
    await judge(5, 'confirmed', { rule_id: 'juste' })
    await judge(2, 'false-positive', { rule_id: 'debut' })
    await judge(3, 'confirmed', { rule_id: 'mitigee' })
    await judge(3, 'false-positive', { rule_id: 'mitigee', project_id: other })
    await judge(1, 'false-positive', { tool: 'trivy', rule_id: 'CVE-2026-1', category: 'sca' })
    const all = await ruleReliability(db.pool, null)
    expect(Object.fromEntries(all.rules.map(r => [r.rule_id, r.state]))).toEqual({ 'regle-x': 'noisy', 'juste': 'reliable', 'debut': 'learning', 'mitigee': 'mixed' })
    expect(all.rules.find(r => r.rule_id === 'mitigee')).toMatchObject({ projects: 2, open: 3 })
    expect(all.tools.map(t => [t.tool, t.real, t.false_positive])).toEqual([['opengrep', 9, 9], ['trivy', 0, 1]])
    expect((await ruleReliability(db.pool, other)).rules.map(r => r.rule_id)).toEqual(['mitigee'])
    const f = await finding()
    expect(await findingRuleReliability(db.pool, f)).toEqual({ real: 1, false_positive: 4, state: 'noisy' })
    expect((await call(`/api/findings/${f}`, 'viewer')).data.rule_reliability).toMatchObject({ state: 'noisy' })
    expect(await findingRuleReliability(db.pool, await finding({ rule_id: 'jamais-jugee' }))).toBeNull()
    expect(await findingRuleReliability(db.pool, await finding({ tool: 'trivy', rule_id: 'CVE-2026-1', category: 'sca' }))).toBeNull()
  })

  it('détail : derniers jugements, dossier commun seulement s\'il ne cache aucun vrai résultat', async () => {
    await judge(3, 'false-positive', { path: 'tests/unit/a.py' })
    await judge(1, 'false-positive', { path: 'tests/b.py' })
    const url = `/api/rule-reliability/rule?tool=opengrep&rule_id=regle-x&project_id=${project}`
    const one = await call(url, 'viewer')
    expect(one.data.false_positive_dir).toBe('tests/**')
    expect(one.data.items).toHaveLength(4)
    expect((one.data.items as object[])[0]).toMatchObject({ label: 'false-positive', reason: 'relu', by: 'operator' })
    await judge(1, 'confirmed', { path: 'tests/vrai.py' })
    expect((await call(url, 'viewer')).data.false_positive_dir).toBeNull()
    expect((await call('/api/rule-reliability/rule?tool=opengrep', 'viewer')).status).toBe(400)
    expect((await call(url, null)).status).toBe(401)
  })

  it('mise de côté : simulée, hors de « À corriger » sauf critique et secret, puis rétablie', async () => {
    const plain = await finding()
    const critical = await finding({ severity: 'critical' })
    const elsewhere = await finding({ project_id: other })
    const scope = { project_id: project, tool: 'opengrep', rule_id: 'regle-x' }
    const sim = await call('/api/rule-reliability/demotions/simulate', 'operator', { method: 'POST', json: scope })
    expect(sim.data).toEqual({ hidden: 1, kept: 1, projects: 1 })
    const body = { ...scope, reason: 'se trompe ici', expires_on: isoDay(30) }
    expect((await call('/api/rule-reliability/demotions', 'viewer', { method: 'POST', json: body })).status).toBe(403)
    expect((await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: body, as: 'bot' })).status).toBe(403)
    expect((await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: { ...body, project_id: null } })).status).toBe(403)
    expect((await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: { ...body, expires_on: isoDay(900) } })).status).toBe(400)
    expect((await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: { ...body, project_id: crypto.randomUUID() } })).status).toBe(404)
    await finding({ tool: 'trivy', rule_id: 'CVE-2026-1', category: 'sca' })
    expect((await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: { ...body, tool: 'trivy', rule_id: 'CVE-2026-1' } })).status).toBe(400)
    await q(`DELETE FROM findings WHERE tool = 'trivy'`)
    const made = await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: body })
    expect(made.status).toBe(201)
    expect((await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: body })).data).toMatchObject({ data: { code: 'E_EXISTS' } })
    const todo = async () => (await listFindings(db.pool, { view: 'todo', limit: 50, offset: 0 }))
    const list = await todo()
    expect(list.items.map(i => i.id).sort()).toEqual([critical, elsewhere].sort())
    expect(list.masked.demoted).toBe(1)
    expect((await listFindings(db.pool, { view: 'demoted', limit: 50, offset: 0 })).items.map(i => i.id)).toEqual([plain])
    expect((await q<{ status: string }>('SELECT status FROM findings WHERE id = $1', [plain])).rows[0]!.status).toBe('new')

    const global = await call('/api/rule-reliability/demotions', 'admin', { method: 'POST', json: { ...body, project_id: null } })
    expect((await todo()).items.map(i => i.id)).toEqual([critical])
    expect((await call(`/api/rule-reliability/demotions/${global.data.id as string}`, 'operator', { method: 'DELETE' })).status).toBe(403)
    expect((await call(`/api/rule-reliability/demotions/${made.data.id as string}`, 'operator', { method: 'DELETE', as: 'bot' })).status).toBe(403)
    expect((await call(`/api/rule-reliability/demotions/${global.data.id as string}`, 'admin', { method: 'DELETE' })).status).toBe(200)
    expect((await call(`/api/rule-reliability/demotions/${made.data.id as string}`, 'operator', { method: 'DELETE' })).status).toBe(200)
    expect((await call(`/api/rule-reliability/demotions/${made.data.id as string}`, 'operator', { method: 'DELETE' })).status).toBe(404)
    expect((await call('/api/rule-reliability/demotions/x', 'operator', { method: 'DELETE' })).status).toBe(404)
    expect((await todo()).items).toHaveLength(3)
    const audit = await q<{ action: string, outcome: string }>(`SELECT action, outcome FROM audit_log WHERE action LIKE 'rule-demotion.%' ORDER BY id`)
    expect(audit.rows.map(r => `${r.action} ${r.outcome}`)).toEqual([
      'rule-demotion.create denied', 'rule-demotion.create denied', 'rule-demotion.create success', 'rule-demotion.create success',
      'rule-demotion.revoke denied', 'rule-demotion.revoke denied', 'rule-demotion.revoke success', 'rule-demotion.revoke success',
    ])
  })

  it('mise de côté échue : sans effet, et remplaçable', async () => {
    await finding()
    await q(`INSERT INTO rule_demotions (project_id, tool, rule_id, reason, expires_on) VALUES ($1, 'opengrep', 'regle-x', 'vieux', current_date - 1)`, [project])
    expect((await listFindings(db.pool, { view: 'todo', limit: 5, offset: 0 })).total).toBe(1)
    await judge(1, 'confirmed')
    const seen = await call(`/api/rule-reliability?project_id=${project}`, 'viewer')
    expect(seen.data.demotions).toEqual([])
    expect((seen.data.rules as Rule[])[0]!.demotion_id).toBeNull()
    const again = await call('/api/rule-reliability/demotions', 'operator', { method: 'POST', json: { project_id: project, tool: 'opengrep', rule_id: 'regle-x', reason: 'de nouveau', expires_on: isoDay(5) } })
    expect(again.status).toBe(201)
    expect(((await call(`/api/rule-reliability?project_id=${project}`, 'viewer')).data.rules as Rule[])[0]!.demotion_id).toBe(again.data.id)
    expect((await call('/api/rule-reliability?project_id=x', 'viewer')).status).toBe(400)
  })

  it('reprise de l\'existant par la migration : statuts en place et journal d\'audit', async () => {
    const sql = await readFile(`${MIGRATIONS_DIR}/054_fiabilite_regles.sql`, 'utf8')
    const backfill = sql.slice(sql.indexOf('-- Reprise de l\'existant'), sql.indexOf('CREATE TRIGGER'))
    await q('ALTER TABLE findings DISABLE TRIGGER findings_human_label')
    const kept = await finding({ status: 'confirmed', status_by: users.operator })
    const bot = await finding({ status: 'confirmed', status_by: users.bot })
    const fixed = await finding({ status: 'fixed' })
    await q(`INSERT INTO audit_log (actor_type, actor_user_id, actor_username, action, outcome, target_type, target_id, details)
             VALUES ('user', $1, 'operator', 'finding.status', 'success', 'finding', $2, '{"to":"confirmed"}')`, [users.operator, fixed])
    await q(backfill)
    await q('ALTER TABLE findings ENABLE TRIGGER findings_human_label')
    expect([await label(kept), await label(bot), await label(fixed)]).toEqual(['real', null, 'real'])
  })
})
