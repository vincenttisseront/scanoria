// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.6 (W18, docs/VEILLE.md) contre un vrai PostgreSQL 16 : résumé de veille
// hebdomadaire. Faits de la semaine calculés sans IA (avis apparus regroupés
// par alias, haut risque, projets touchés, alertes par raison, corrigés,
// avis retirés, bases trop anciennes) ; vue de l'IA sans les projets « aucun
// envoi à l'IA », recalculée au moment de l'envoi (un projet passé en
// « aucun envoi » après le calcul n'y figure plus) ; semaine nommée d'après la
// semaine couverte ; abonnement par défaut des administrateurs ; envoi unique
// et transactionnel (un envoi en échec reste à faire), tout de suite sans
// connecteur, après le résumé IA ou au plus tard après 30 minutes ; API de la
// page Veille (résumé IA masqué sans connecteur) ; semaines reprises dans le
// rapport mensuel global (I20), résumé IA seulement avec le connecteur.

import { randomBytes } from 'node:crypto'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { veilleDigestTick, DIGEST_AI_WAIT_MS, type DigestData } from '../../server/veille/digest'
import { weekStart } from '../../server/reports/weekly'
import { aiInputOf as monthlyAiInput, buildMonthlyData } from '../../server/reports/monthly'
import { renderMonthlyPdf } from '../../server/reports/pdf'
import { clearConnectorCache } from '../../server/ai/enqueue'
import { summarizeVeille } from '../../server/ai/tasks/veille-digest'
import { buildDigestData } from '../../server/veille/digest-facts'

describe.skipIf(!DATABASE_URL)('veille 1.3.6 : résumé de veille hebdomadaire (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let viewer: Client
  const ids: Record<string, number> = {}
  const projects: Record<'portail' | 'secret', string> = { portail: '', secret: '' }
  const scans: Record<'portail' | 'secret', string> = { portail: '', secret: '' }
  // Lundi 8 h de la semaine en cours : le résumé couvre les 7 jours qui précèdent
  // lundi 7 h, et porte le numéro de la semaine couverte (la précédente).
  const { at } = weekStart(new Date())
  const { week } = weekStart(new Date(at.getTime() - 7 * 86_400_000))
  const now = new Date(at.getTime() + 3_600_000)
  const day = (n: number) => new Date(at.getTime() - n * 86_400_000)
  const tick = (when = now) => veilleDigestTick(h.db.pool, when, { force: true, staleSources: async () => ['KEV'] })
  const load = (subjectId: string) => summarizeVeille.load(h.db.pool, { subjectId } as Parameters<typeof summarizeVeille.load>[1])

  const q = async <T = Record<string, unknown>>(sql: string, params: unknown[] = []) => (await h.db.pool.query(sql, params)).rows as T[]
  const deliveries = () => q<{ user_id: string | null, dedup_key: string, data: { facts: Record<string, unknown>, items: { label: string }[], digest: { id: string } } }>(
    `SELECT user_id::text, dedup_key, data FROM notification_deliveries WHERE event = 'veille.weekly' ORDER BY created_at`)
  const endpointFile = () => join(h.root, 'ai.json')
  async function connector(enabled: boolean) {
    await writeFile(endpointFile(), JSON.stringify(enabled
      ? { version: 1, enabled: true, url: 'https://ollama.exemple.test:11434', scheme: 'https', host: 'ollama.exemple.test', port: 11434, addresses: ['192.0.2.10'], insecure: false, token: false, ca: false, literal: false, pinned_at: '2026-11-24T09:00:00Z' }
      : { version: 1, enabled: false }))
    clearConnectorCache()
  }

  async function finding(project: 'portail' | 'secret', v: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'osv-scanner', rule_id: 'r', category: 'sca', severity: 'high', title: 'Vulnérabilité', created_at: day(2), ...v }
    if (row.package && typeof row.package !== 'string') row.package = JSON.stringify(row.package)
    const cols = Object.keys(row)
    return (await q<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, last_scan_id, ${cols.join(', ')})
       VALUES ($1, $2, $3, ${cols.map((_, i) => `$${i + 4}`).join(', ')}) RETURNING id::text`,
      [projects[project], randomBytes(32).toString('hex'), scans[project], ...cols.map(c => row[c])]))[0]!.id
  }
  const pkg = (name: string, version = '1.0.0') => ({ ecosystem: 'npm', name, version, fixed: [] })

  beforeAll(async () => {
    h = await startHarness('resume')
    process.env.NUXT_AI_ENDPOINT_FILE = endpointFile()
    process.env.NUXT_AI_STATUS_FILE = join(h.root, 'ai-status.json')
    await connector(false)
    admin = await h.login('r-admin', 'admin')
    viewer = await h.login('r-viewer', 'viewer')
    for (const u of ['r-admin', 'r-viewer']) {
      await h.db.pool.query(`UPDATE users SET email = $2 WHERE username = $1`, [u, `${u}@exemple.test`])
      ids[u] = Number((await q<{ id: string }>(`SELECT id FROM users WHERE username = $1`, [u]))[0]!.id)
    }
    const smtp = await h.call('/api/notifications/channels', { method: 'POST', client: admin,
      json: { kind: 'smtp', name: 'Courriel', config: { host: '127.0.0.1', port: 1, from: 'scanoria@exemple.test', to: ['secu@exemple.test'], username: 'scanoria' }, password: randomBytes(12).toString('hex') } })
    expect(smtp.status).toBe(201)
  }, 60_000)

  afterAll(async () => {
    delete process.env.NUXT_AI_ENDPOINT_FILE
    delete process.env.NUXT_AI_STATUS_FILE
    clearConnectorCache()
    await h?.close()
  })

  it('appliance sans projet : aucun résumé ; abonnement par défaut des administrateurs', async () => {
    expect(await tick()).toEqual({ created: 0, sent: 0 })
    expect(await q(`SELECT 1 FROM veille_digests`)).toEqual([])
    const subs = await q<{ user_id: string }>(`SELECT user_id::text FROM notification_subscriptions WHERE event = 'veille.weekly'`)
    expect(subs).toEqual([{ user_id: String(ids['r-admin']) }])
    expect((await h.call('/api/veille/digest')).status).toBe(401)
    expect((await h.call('/api/veille/digest', { client: viewer })).data).toEqual({ digest: null })
  })

  it('faits de la semaine sans IA, envoyés une fois tout de suite sans connecteur', async () => {
    for (const slug of ['portail', 'secret'] as const) {
      projects[slug] = (await q<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id, ai_opt_out)
         VALUES ($1, $2, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), $3) RETURNING id::text`,
        [slug, slug === 'portail' ? 'Portail' : 'Secret', slug === 'secret']))[0]!.id
      scans[slug] = (await q<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at)
         SELECT id, 1, 'manual', 50, 'main', profile_id, gate_id, 'done', now() FROM projects WHERE id = $1 RETURNING id::text`, [projects[slug]]))[0]!.id
    }
    // Avis de la semaine vu par deux outils (alias GHSA ↔ CVE) dans Portail, exploité (KEV).
    const kev = await finding('portail', { vuln_ids: ['GHSA-aaaa-bbbb-cccc', 'CVE-2026-2001'], rule_id: 'GHSA-aaaa-bbbb-cccc', package: pkg('fusion', '2.4.0'), title: 'Pollution de prototype' })
    await finding('portail', { tool: 'trivy', vuln_ids: ['CVE-2026-2001'], rule_id: 'CVE-2026-2001', package: pkg('fusion', '2.4.0'), severity: 'critical', title: 'Pollution de prototype' })
    // Avis de la semaine du seul projet « aucun envoi à l'IA ».
    await finding('secret', { vuln_ids: ['CVE-2026-2002'], rule_id: 'CVE-2026-2002', package: pkg('interne-lib'), severity: 'medium', title: 'Traversée de répertoire' })
    // Avis plus ancien, encore ouvert (pas de la semaine).
    await finding('portail', { vuln_ids: ['CVE-2026-2003'], rule_id: 'CVE-2026-2003', package: pkg('ancien'), severity: 'low', created_at: day(20) })
    // Corrigé pendant la semaine ; SAST jamais compté.
    await finding('portail', { vuln_ids: ['CVE-2026-2004'], rule_id: 'CVE-2026-2004', package: pkg('corrige'), status: 'fixed', status_at: day(1), created_at: day(30) })
    await finding('portail', { tool: 'semgrep', category: 'sast', vuln_ids: ['CVE-2026-2005'], rule_id: 'x', path: 'a.js' })
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev, kev_added) VALUES ('CVE-2026-2001', true, '2026-12-10')`)
    // Alertes : une de la semaine (exploitée), une de reprise silencieuse, une trop ancienne.
    await h.db.pool.query(`INSERT INTO veille_alerts (finding_id, project_id, advisory, reasons, alerted_at) VALUES ($1, $2, 'CVE-2026-2001', '{exploited}', $3)`, [kev, projects.portail, day(1)])
    const old = await finding('portail', { vuln_ids: ['CVE-2026-2006'], rule_id: 'CVE-2026-2006', status: 'fixed', status_at: day(40), created_at: day(40) })
    await h.db.pool.query(`INSERT INTO veille_alerts (finding_id, project_id, advisory, reasons, alerted_at) VALUES ($1, $2, 'CVE-2026-2006', '{weaponized}', $3)`, [old, projects.portail, day(10)])
    // Avis retiré pendant la semaine qui touchait un résultat.
    await h.db.pool.query(`INSERT INTO advisories_withdrawn (source, advisory_id, ecosystem, withdrawn_at, aliases) VALUES ('osv', 'GHSA-dddd-eeee-ffff', 'npm', $1, '{CVE-2026-2003}')`, [day(3)])

    expect(await tick()).toEqual({ created: 1, sent: 1 })
    const [row] = await q<{ id: string, week: string, status: string, data: DigestData, period_start: Date, period_end: Date }>(`SELECT id::text, week, status, data, period_start, period_end FROM veille_digests`)
    const prevMonday = new Date(at)
    prevMonday.setDate(prevMonday.getDate() - 7)
    expect(row).toMatchObject({ week, status: 'sent', period_start: prevMonday, period_end: at })
    expect(await q(`SELECT column_name FROM information_schema.columns WHERE table_name = 'veille_digests' AND column_name = 'ai_data'`)).toEqual([])
    expect(row!.data.facts).toEqual({
      advisories_new: 2, advisories_new_high_risk: 1, projects_touched: 2,
      alerts: 1, alerts_by_reason: { malicious: 0, exploited: 1, weaponized: 0 },
      fixed: 1, fixed_advisories: 1, open_advisories: 3, open_high_risk: 1, withdrawn: 1, stale_sources: ['KEV'],
    })
    expect(row!.data.top.map(a => a.key)).toEqual(['CVE-2026-2001', 'CVE-2026-2002'])
    expect(row!.data.top[0]).toMatchObject({ severity: 'critical', risk: ['exploited'], kev: true, project_count: 1, projects: [{ slug: 'portail', name: 'Portail' }], components: ['npm/fusion@2.4.0'] })
    // Vue de l'IA, recalculée : rien du projet « aucun envoi à l'IA ».
    const aiView = await buildDigestData(h.db.pool, row!.period_start, row!.period_end, row!.week, { aiOnly: true, staleSources: ['KEV'] })
    expect(aiView.facts).toMatchObject({ advisories_new: 1, projects_touched: 1, open_advisories: 2 })
    expect(JSON.stringify(aiView)).not.toMatch(/secret|interne-lib|CVE-2026-2002/i)
    expect(await q(`SELECT 1 FROM ai_tasks WHERE kind = 'summarize-veille'`)).toEqual([])

    const sent = await deliveries()
    expect(sent.map(d => [d.user_id, d.dedup_key])).toEqual([[String(ids['r-admin']), `veille.weekly:${week}`]])
    expect(sent[0]!.data.digest).toEqual({ id: row!.id })
    expect(sent[0]!.data.facts).toMatchObject({ week, advisories_new: 2, advisories_new_high_risk: 1, alerts: 1, stale_sources: 'KEV' })
    expect(sent[0]!.data.items.map(i => i.label)).toEqual(['CVE-2026-2001 · Pollution de prototype', 'CVE-2026-2002 · Traversée de répertoire'])
    // Un second passage ne crée ni n'envoie rien.
    expect(await tick()).toEqual({ created: 0, sent: 0 })
    expect(await deliveries()).toHaveLength(1)
  })

  it('tâche IA : entrée recalculée à l\'envoi (opt-out tardif respecté), identifiants inventés neutralisés', async () => {
    const id = (await q<{ id: string }>(`SELECT id::text FROM veille_digests`))[0]!.id
    const input = await load(id)
    expect(input).toMatchObject({ week, facts: { advisories_new: 1, projects_touched: 1 }, top: [{ key: 'CVE-2026-2001', projects: ['portail'] }] })
    expect(JSON.stringify(input)).not.toMatch(/secret|interne-lib|CVE-2026-2002/i)
    // Portail passe en « aucun envoi à l'IA » après le calcul du résumé : plus rien de lui.
    await h.db.pool.query(`UPDATE projects SET ai_opt_out = true WHERE id = $1`, [projects.portail])
    const late = await load(id)
    expect(late).toMatchObject({ week, facts: { advisories_new: 0, projects_touched: 0 }, top: [] })
    expect(JSON.stringify(late)).not.toMatch(/portail|fusion|CVE-2026-2001/i)
    await h.db.pool.query(`UPDATE projects SET ai_opt_out = false WHERE id = $1`, [projects.portail])
    expect(await load('pas-un-uuid')).toBeNull()
    const out = summarizeVeille.finalize({ headline: 'Semaine chargée', week_summary: 'CVE-2026-2001 est exploitée ; CVE-2026-9999 aussi.', actions: ['Mettre à jour fusion (CVE-2026-2001).'] }, input!)
    expect(out.week_summary).toBe('CVE-2026-2001 est exploitée ; [?] aussi.')
  })

  it('résumé IA attendu au plus 30 minutes, puis montré sur la page Veille avec le connecteur', async () => {
    // Semaine d'avant reconstituée (deux semaines plus tôt), en attente de son résumé IA.
    const prev = weekStart(new Date(at.getTime() - 14 * 86_400_000))
    const pending = (await q<{ id: string }>(
      `INSERT INTO veille_digests (week, period_start, period_end, data, created_at)
       SELECT $1, $2, $3, data, $4 FROM veille_digests LIMIT 1 RETURNING id::text`,
      [prev.week, prev.at, new Date(prev.at.getTime() + 7 * 86_400_000), now]))[0]!.id
    await h.db.pool.query(`INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status) VALUES ('summarize-veille', 'digest', $1, 10, 'queued')`, [pending])
    expect(await tick()).toEqual({ created: 0, sent: 0 })
    expect(await tick(new Date(now.getTime() + DIGEST_AI_WAIT_MS + 60_000))).toEqual({ created: 0, sent: 1 })
    expect((await deliveries()).map(d => d.dedup_key)).toEqual([`veille.weekly:${week}`, `veille.weekly:${prev.week}`])

    // Résumé IA prêt pour la semaine en cours : masqué sans connecteur, montré avec.
    const id = (await q<{ id: string }>(`SELECT id::text FROM veille_digests WHERE week = $1`, [week]))[0]!.id
    await h.db.pool.query(
      `INSERT INTO ai_tasks (kind, subject_type, subject_id, priority, status, locale, output, model, model_digest, finished_at)
       VALUES ('summarize-veille', 'digest', $1, 10, 'done', 'fr', $2, 'qwen-test:14b', $3, now())`,
      [id, { headline: 'Une faille exploitée touche Portail.', week_summary: 'CVE-2026-2001 est exploitée.', actions: ['Mettre à jour fusion.'] }, 'a'.repeat(64)])
    const off = await h.call('/api/veille/digest', { client: viewer })
    expect(off.status).toBe(200)
    expect(off.data.digest).toMatchObject({ id, week, status: 'sent', summary: null, summary_pending: false, data: { facts: { advisories_new: 2 } } })
    await connector(true)
    const on = await h.call('/api/veille/digest', { client: viewer })
    expect(on.data.digest.summary).toEqual({ headline: 'Une faille exploitée touche Portail.', week_summary: 'CVE-2026-2001 est exploitée.', actions: ['Mettre à jour fusion.'], model: 'qwen-test:14b', digest: 'a'.repeat(64) })
    const output = await h.call(`/api/ai/output?kind=summarize-veille&subject_id=${id}`, { client: viewer })
    expect(output.data).toMatchObject({ enabled: true, task: { status: 'done', model: 'qwen-test:14b' } })
    await connector(false)
  })

  it('envoi en échec : rien de marqué envoyé, repris au passage suivant', async () => {
    const prev = weekStart(new Date(at.getTime() - 21 * 86_400_000))
    const id = (await q<{ id: string }>(
      `INSERT INTO veille_digests (week, period_start, period_end, data, created_at)
       SELECT $1, $2, $3, data, $4 FROM veille_digests LIMIT 1 RETURNING id::text`,
      [prev.week, prev.at, new Date(prev.at.getTime() + 7 * 86_400_000), now]))[0]!.id
    await h.db.pool.query(`CREATE FUNCTION test_refuse_weekly() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refus de test'; END $$`)
    await h.db.pool.query(`CREATE TRIGGER test_refuse_weekly BEFORE INSERT ON notification_deliveries FOR EACH ROW WHEN (NEW.event = 'veille.weekly') EXECUTE FUNCTION test_refuse_weekly()`)
    try {
      expect(await tick()).toEqual({ created: 0, sent: 0 })
      expect(await q(`SELECT status FROM veille_digests WHERE id = $1`, [id])).toEqual([{ status: 'pending' }])
    }
    finally {
      await h.db.pool.query(`DROP TRIGGER test_refuse_weekly ON notification_deliveries`)
      await h.db.pool.query(`DROP FUNCTION test_refuse_weekly()`)
    }
    expect(await tick()).toEqual({ created: 0, sent: 1 })
    expect(await q(`SELECT status FROM veille_digests WHERE id = $1`, [id])).toEqual([{ status: 'sent' }])
    expect((await deliveries()).map(d => d.dedup_key)).toContain(`veille.weekly:${prev.week}`)
  })

  it('rapport mensuel global : semaines de veille, sans texte IA dans la vue de l\'IA', async () => {
    const period = new Date(Date.UTC(day(7).getUTCFullYear(), day(7).getUTCMonth(), 1)).toISOString().slice(0, 10)
    const d = await buildMonthlyData(h.db.pool, period, null, 'fr', { aiNotes: true })
    // La semaine qui commence dans le mois du rapport y figure (au plus 6).
    const w = d.veille!.find(x => x.week === week)
    expect(w).toMatchObject({ advisories_new: 2, advisories_new_high_risk: 1, alerts: 1, top: ['CVE-2026-2001', 'CVE-2026-2002'], stale_sources: ['KEV'] })
    expect(w!.summary).toMatchObject({ headline: 'Une faille exploitée touche Portail.', model: 'qwen-test:14b' })
    // Sans connecteur (aiNotes absent) : aucun texte IA dans le rapport.
    const noAi = await buildMonthlyData(h.db.pool, period, null, 'fr')
    expect(noAi.veille!.find(x => x.week === week)).toMatchObject({ advisories_new: 2, summary: null })
    const ai = monthlyAiInput(await buildMonthlyData(h.db.pool, period, null, 'fr', { aiOnly: true }))
    expect(JSON.stringify(ai.veille)).not.toMatch(/faille exploitée|CVE-2026-2002|headline/)
    expect(ai.veille!.every(x => !('summary' in x))).toBe(true)
    const pdf = await renderMonthlyPdf(d, null, new Date('2026-12-01T06:00:00Z'))
    expect(pdf.length).toBeGreaterThan(1000)
    // Rapport d'un projet : aucune semaine de veille (le résumé est global).
    expect((await buildMonthlyData(h.db.pool, period, projects.portail, 'fr')).veille).toBeUndefined()
  })
})
