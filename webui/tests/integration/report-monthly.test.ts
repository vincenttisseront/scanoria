// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10, I20 (0.9 chantier A) : rapport mensuel contre un vrai PostgreSQL 16 et
// le faux serveur Ollama. Agrégats du mois, PDF signé par son empreinte,
// rapport complet sans IA, entrée IA limitée aux agrégats et sans les projets
// « aucun envoi à l'IA », production à la demande par un administrateur.

import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startAiConsole, type AiConsole, type Client } from '../helpers/ai-console'
import { aiInputOf, buildMonthlyData, periodEnd, previousPeriod, total } from '../../server/reports/monthly'
import { renderMonthlyPdf } from '../../server/reports/pdf'
import { monthlyReportTick, reportPath } from '../../server/reports/tick'
import { readReportPdf } from '../../server/reports/api'

describe('rapport mensuel : fonctions pures', () => {
  it('période du mois écoulé et fin de période', () => {
    expect(previousPeriod(new Date('2026-12-01T03:00:00Z'))).toBe('2026-11-01')
    expect(previousPeriod(new Date('2027-01-15T00:00:00Z'))).toBe('2026-12-01')
    expect(periodEnd('2026-12-01')).toBe('2027-01-01')
    expect(total({ critical: 1, high: 2, medium: 3, low: 4, info: 5 })).toBe(15)
    expect(() => reportPath('../etc/passwd')).toThrow()
  })
})

describe.skipIf(!DATABASE_URL)('rapport mensuel (F10, I20, PostgreSQL réel)', () => {
  let c: AiConsole
  let admin: Client
  let viewer: Client
  let dir: string
  let portail: string
  let secret: string
  const period = previousPeriod(new Date())
  const inMonth = `${period}T12:00:00Z`

  async function project(slug: string, optOut: boolean): Promise<string> {
    return (await c.db.pool.query<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $2) RETURNING id`, [slug, optOut])).rows[0]!.id
  }
  async function finding(projectId: string, o: { severity: string, created: string, status?: string, fixed?: string | null, path: string, title: string }) {
    await c.db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, status, created_at, status_at)
       VALUES ($1, $2, 'semgrep', 'r', 'sast', $3, $4, $5, $6, $7, $8)`,
      [projectId, randomBytes(32).toString('hex'), o.severity, o.title, o.path, o.status ?? 'new', o.created, o.fixed ?? o.created])
  }

  beforeAll(async () => {
    c = await startAiConsole('report-monthly')
    dir = await mkdtemp(join(tmpdir(), 'scanoria-reports-'))
    process.env.NUXT_REPORTS_DIR = dir
    admin = await c.login('r-admin', 'admin')
    viewer = await c.login('r-viewer', 'viewer')
    // Appliance en service depuis un an : les mois écoulés peuvent être produits.
    await c.db.pool.query(`UPDATE users SET created_at = now() - interval '1 year'`)
    portail = await project('portail', false)
    secret = await project('projet-secret', true)
    await finding(portail, { severity: 'critical', created: inMonth, path: 'src/chemin-confidentiel.js', title: 'titre-confidentiel' })
    await finding(portail, { severity: 'high', created: '2025-01-10T00:00:00Z', path: 'a.js', title: 'vieux' })
    await finding(portail, { severity: 'medium', created: '2025-01-10T00:00:00Z', status: 'fixed', fixed: inMonth, path: 'b.js', title: 'corrigé' })
    await finding(secret, { severity: 'high', created: inMonth, path: 'x.js', title: 'x' })
  }, 60_000)

  afterAll(async () => {
    await c?.close()
    delete process.env.NUXT_REPORTS_DIR
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  it('agrégats du mois : nouveaux, corrigés, dette ouverte et son âge', async () => {
    const d = await buildMonthlyData(c.db.pool, period, null, 'fr')
    expect(d.schema).toBe('scanoria-monthly-report/1')
    expect(d.findings.new_by_severity).toMatchObject({ critical: 1, high: 1 })
    expect(d.findings.fixed_by_severity.medium).toBe(1)
    expect(d.findings.open_age.gt90).toBeGreaterThanOrEqual(1)
    expect(d.projects.map(p => p.slug).sort((a, b) => a.localeCompare(b))).toEqual(['portail', 'projet-secret'])
    const one = await buildMonthlyData(c.db.pool, period, portail, 'en')
    expect(one.scope).toBe('project')
    expect(one.findings.new_by_severity.high).toBe(0)
    // Vue IA : sans le projet « aucun envoi », sans chemin ni titre.
    const ai = aiInputOf(await buildMonthlyData(c.db.pool, period, null, 'fr', { aiOnly: true }))
    const text = JSON.stringify(ai)
    expect(ai.projects.map(p => p.slug)).toEqual(['portail'])
    expect(text).not.toContain('projet-secret')
    expect(text).not.toContain('chemin-confidentiel')
    expect(text).not.toContain('titre-confidentiel')
    expect(ai.findings.new_by_severity.high).toBe(0)
  })

  it('PDF : FR et EN, avec et sans commentaire IA', async () => {
    const d = await buildMonthlyData(c.db.pool, period, null, 'fr')
    const plain = Buffer.from(await renderMonthlyPdf(d, null, new Date()))
    expect(plain.subarray(0, 5).toString()).toBe('%PDF-')
    const withAi = Buffer.from(await renderMonthlyPdf({ ...d, locale: 'en' }, { headline: 'Debt is ageing — “older” ½', trends: 'x '.repeat(600), attention: ['a', 'b'], model: 'modele', digest: 'sha256:abc' }, new Date()))
    expect(withAi.length).toBeGreaterThan(plain.length)
  })

  it('sans connecteur : le rapport est produit sans IA puis envoyé', async () => {
    await c.setConnector(false)
    await c.db.pool.query(
      `INSERT INTO notification_channels (kind, name, config) VALUES ('smtp', 'Courriel', '{"host":"smtp.exemple.test","port":587,"security":"starttls","allow_insecure":false,"from":"scanoria@exemple.test","to":[],"username":null,"ca_pem":null,"locale":"fr"}')`)
    await c.db.pool.query(`UPDATE users SET email = 'r-admin@exemple.test' WHERE username = 'r-admin'`)
    await c.db.pool.query(
      `INSERT INTO notification_subscriptions (channel_id, event, user_id) SELECT id, 'report.monthly', (SELECT id FROM users WHERE username = 'r-admin') FROM notification_channels`)
    const first = await monthlyReportTick(c.db.pool, new Date(), dir)
    expect(first).toMatchObject({ created: 1, prepared: 1, errors: 0 })
    const second = await monthlyReportTick(c.db.pool, new Date(), dir)
    expect(second).toMatchObject({ created: 0, done: 1 })
    const list = await c.call('/api/reports/monthly', { client: viewer })
    expect(list.status).toBe(200)
    const r = list.data.reports[0]
    expect(r).toMatchObject({ period, status: 'done', ai_commented: false, project_id: null })
    expect(r.summary.open_critical).toBe(1)
    const d = (await c.db.pool.query(`SELECT data FROM notification_deliveries WHERE event = 'report.monthly'`)).rows
    expect(d).toHaveLength(1)
    expect(d[0].data.link).toBe(`/reports?id=${r.id}`)
    const pdf = await c.call(`/api/reports/monthly/${r.id}/pdf`, { client: viewer })
    expect(pdf.status).toBe(200)
    expect(String(pdf.data).startsWith('%PDF-')).toBe(true)
    // Fichier altéré : refusé (empreinte).
    await writeFile(reportPath(r.id, dir), 'altéré')
    expect(await readReportPdf(c.db.pool, r.id, dir)).toBeNull()
    expect((await c.call(`/api/reports/monthly/${r.id}/pdf`, { client: viewer })).status).toBe(404)
  })

  it('avec connecteur : commentaire I20 joint, entrée sans données sensibles', async () => {
    await c.setConnector(true)
    expect((await c.call('/api/reports/monthly', { method: 'POST', client: viewer, json: { period } })).status).toBe(403)
    expect((await c.call('/api/reports/monthly', { method: 'POST', client: admin, json: { period: `${new Date().toISOString().slice(0, 7)}-01` } })).status).toBe(400)
    expect((await c.call('/api/reports/monthly', { method: 'POST', client: admin, json: { period, project_id: '00000000-0000-4000-8000-000000000000' } })).status).toBe(404)
    expect((await c.call('/api/reports/monthly', { method: 'POST', client: admin, json: { period: '1990-01-01' } })).status).toBe(400)
    const gen = await c.call('/api/reports/monthly', { method: 'POST', client: admin, json: { period } })
    expect(gen.status).toBe(202)
    const optOut = await c.call('/api/reports/monthly', { method: 'POST', client: admin, json: { period, project_id: secret } })
    expect(optOut.status).toBe(202)
    // Un projet préparé puis passé en « aucun envoi à l'IA » avant l'envoi n'est pas transmis.
    const late = await project('projet-tardif', false)
    await finding(late, { severity: 'low', created: inMonth, path: 'l.js', title: 'l' })
    await monthlyReportTick(c.db.pool, new Date(), dir) // préparation, tâche IA demandée
    await c.db.pool.query(`UPDATE projects SET ai_opt_out = true WHERE id = $1`, [late])
    expect((await c.db.pool.query(`SELECT subject_id FROM ai_tasks WHERE kind = 'comment-monthly-report'`)).rows.map(x => x.subject_id)).toEqual([gen.data.id])
    await c.drain()
    await monthlyReportTick(c.db.pool, new Date(), dir)
    const reports = (await c.call('/api/reports/monthly', { client: admin })).data.reports as { id: string, status: string, ai_commented: boolean }[]
    expect(reports.find(x => x.id === gen.data.id)).toMatchObject({ status: 'done', ai_commented: true })
    expect(reports.find(x => x.id === optOut.data.id)).toMatchObject({ status: 'done', ai_commented: false })
    const sentToAi = c.fake.requests.filter(r => r.path === '/api/chat').map(r => r.body).join('\n')
    expect(sentToAi).toContain('portail')
    expect(sentToAi).not.toContain('projet-secret')
    expect(sentToAi).not.toContain('projet-tardif')
    expect(sentToAi).not.toContain('chemin-confidentiel')
    expect(sentToAi).not.toContain('titre-confidentiel')
    const audit = await c.db.pool.query(`SELECT 1 FROM audit_log WHERE action = 'report.monthly-generate'`)
    expect(audit.rows).toHaveLength(2)
  })
})
