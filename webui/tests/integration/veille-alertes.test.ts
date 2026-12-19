// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W12, W13, W17, W20, docs/VEILLE.md) contre un vrai PostgreSQL 16, par
// l'API de la console : abonnements par défaut (administrateurs : tout ;
// chacun : ce qui le touche) ; fil Veille regroupé par alias entre outils et
// projets, filtres (haut risque, « ce qui me touche », recherche par alias) ;
// alerte immédiate : reprise silencieuse à la mise en service, alerte d'un
// avis nouveau aux administrateurs et aux responsables (CODEOWNERS) ou
// personnes qui suivent le composant, nouvelle alerte sur une raison nouvelle,
// MAL- seul non notifié, avis retiré ignoré, alerte oubliée une fois corrigé ;
// portée « mine » refusée hors des événements qui ont un public ; composants
// suivis ; couverture de veille et trou « watch-uncovered » d'une analyse.

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { veilleAlertPass, ALERTS_STARTED_KEY } from '../../server/veille/alerts'
import { recordWatchCoverage } from '../../server/veille/coverage'
import { loadGateInput } from '../../server/gates/evaluate'

describe.skipIf(!DATABASE_URL)('veille 1.3.2 : page, alerte immédiate, abonnements, couverture (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let dev: Client
  let other: Client
  const ids: Record<string, number> = {}
  const projects: Record<'portail' | 'api', string> = { portail: '', api: '' }
  const scans: Record<'portail' | 'api', string> = { portail: '', api: '' }
  const f: Record<string, string> = {}

  const q = async <T = Record<string, unknown>>(sql: string, params: unknown[] = []) => (await h.db.pool.query(sql, params)).rows as T[]
  const pass = () => veilleAlertPass(h.db.pool)
  const deliveries = (key?: string) => q<{ user_id: string | null, dedup_key: string, data: { facts: Record<string, unknown>, items: unknown[] } & Record<string, unknown> }>(
    `SELECT user_id::text, dedup_key, data FROM notification_deliveries WHERE event = 'veille.alert' AND ($1::text IS NULL OR dedup_key LIKE $1) ORDER BY user_id, created_at`,
    [key ? `%${key}%` : null])

  async function finding(project: 'portail' | 'api', v: Record<string, unknown>): Promise<string> {
    const row: Record<string, unknown> = { tool: 'osv-scanner', rule_id: 'r', category: 'sca', severity: 'high', title: 'Vulnérabilité', ...v }
    if (row.package && typeof row.package !== 'string') row.package = JSON.stringify(row.package)
    const cols = Object.keys(row)
    return (await q<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, last_scan_id, ${cols.join(', ')})
       VALUES ($1, $2, $3, ${cols.map((_, i) => `$${i + 4}`).join(', ')}) RETURNING id::text`,
      [projects[project], randomBytes(32).toString('hex'), scans[project], ...cols.map(c => row[c])]))[0]!.id
  }
  const pkg = (name: string, version = '1.0.0', fixed: string[] = [], ecosystem = 'npm') => ({ ecosystem, name, version, fixed })

  beforeAll(async () => {
    h = await startHarness('veille')
    admin = await h.login('v-admin', 'admin')
    dev = await h.login('v-dev', 'viewer')
    other = await h.login('v-other', 'viewer')
    for (const u of ['v-admin', 'v-dev', 'v-other']) {
      await h.db.pool.query(`UPDATE users SET email = $2 WHERE username = $1`, [u, `${u}@exemple.test`])
      ids[u] = Number((await q<{ id: string }>(`SELECT id FROM users WHERE username = $1`, [u]))[0]!.id)
    }
    const smtp = await h.call('/api/notifications/channels', { method: 'POST', client: admin,
      json: { kind: 'smtp', name: 'Courriel', config: { host: '127.0.0.1', port: 1, from: 'scanoria@exemple.test', to: ['secu@exemple.test'], username: 'scanoria' }, password: randomBytes(12).toString('hex') } })
    expect(smtp.status).toBe(201)
    for (const slug of ['portail', 'api'] as const) {
      projects[slug] = (await q<{ id: string }>(
        `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
         VALUES ($1, $2, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id::text`,
        [slug, slug === 'portail' ? 'Portail' : 'API']))[0]!.id
      scans[slug] = (await q<{ id: string }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at)
         SELECT id, 1, 'manual', 50, 'main', profile_id, gate_id, 'done', now() FROM projects WHERE id = $1 RETURNING id::text`, [projects[slug]]))[0]!.id
    }
    // Même avis vu par deux outils dans un projet (GHSA et CVE), et dans un autre projet.
    f.ghsa = await finding('portail', { vuln_ids: ['GHSA-xxxx-yyyy-zzzz', 'CVE-2026-1001'], rule_id: 'GHSA-xxxx-yyyy-zzzz', package: pkg('lodash', '4.17.0', ['4.17.21']), owners: ['@v-dev'], title: 'Pollution de prototype' })
    f.trivy = await finding('portail', { tool: 'trivy', vuln_ids: ['CVE-2026-1001'], rule_id: 'CVE-2026-1001', package: pkg('lodash', '4.17.0', ['4.17.21']), owners: ['@v-dev'], severity: 'critical', title: 'Pollution de prototype' })
    f.api = await finding('api', { tool: 'grype', vuln_ids: ['CVE-2026-1001'], rule_id: 'CVE-2026-1001', package: pkg('lodash', '4.17.0', ['4.17.21']) })
    f.msf = await finding('portail', { vuln_ids: ['CVE-2026-1002'], rule_id: 'CVE-2026-1002', package: pkg('org.apache.logging:log4j-core', '2.14.0', [], 'maven'), title: 'Injection JNDI' })
    f.mal = await finding('api', { vuln_ids: ['MAL-2026-0001'], rule_id: 'MAL-2026-0001', malicious: true, severity: 'critical', package: pkg('evil-pkg') })
    f.calm = await finding('api', { vuln_ids: ['CVE-2026-1003'], rule_id: 'CVE-2026-1003', severity: 'medium', package: pkg('calm-lib') })
    f.sast = await finding('portail', { tool: 'semgrep', category: 'sast', vuln_ids: ['CVE-2026-1001'], path: 'a.js' })
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev, kev_added) VALUES ('CVE-2026-1001', true, '2026-12-10')`)
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, metasploit) VALUES ('CVE-2026-1002', '{"msf_exploit": 1}')`)
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  it('abonnements par défaut : administrateurs à tout, chacun à ce qui le touche', async () => {
    const subs = await q<{ user_id: string, scope: string }>(
      `SELECT user_id::text, scope FROM notification_subscriptions WHERE event = 'veille.alert' ORDER BY user_id`)
    expect(subs).toEqual([
      { user_id: String(ids['v-admin']), scope: 'all' },
      { user_id: String(ids['v-dev']), scope: 'mine' },
      { user_id: String(ids['v-other']), scope: 'mine' },
    ])
    // « mine » : seulement pour un compte, et seulement pour un événement qui a un public.
    const bad = await h.call('/api/notifications/me', { method: 'POST', client: dev, json: { events: ['scan.failed'], scope: 'mine' } })
    expect(bad).toMatchObject({ status: 409, data: { data: { reason: 'E_SCOPE_EVENT' } } })
    const channel = (await q<{ id: string }>(`SELECT id::text FROM notification_channels`))[0]!.id
    const global = await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: channel, events: ['veille.alert'], scope: 'mine' } })
    expect(global).toMatchObject({ status: 409, data: { data: { reason: 'E_SCOPE_PERSONAL_ONLY' } } })
    await expect(h.db.pool.query(
      `INSERT INTO notification_subscriptions (channel_id, event, scope) VALUES ($1, 'veille.alert', 'mine')`, [channel])).rejects.toThrow(/scope_user/)
    const me = await h.call('/api/notifications/me', { client: dev })
    expect(me.data.mine_events).toEqual(['veille.alert'])
  })

  it('fil : regroupé par alias entre outils et projets, sans SAST, risque et composants', async () => {
    expect((await h.call('/api/veille')).status).toBe(401)
    const r = await h.call('/api/veille?sort=risk', { client: other })
    expect(r.status).toBe(200)
    expect(r.data.items.map((i: { key: string }) => i.key)).toEqual(['CVE-2026-1001', 'CVE-2026-1002', 'MAL-2026-0001', 'CVE-2026-1003'])
    const main = r.data.items[0]
    expect(main).toMatchObject({
      ids: ['CVE-2026-1001', 'GHSA-xxxx-yyyy-zzzz'], severity: 'critical', risk: ['exploited'], kev: true, maturity: 3,
      findings: 3, mine: false, withdrawn: false, alerted_at: null,
      components: [{ ecosystem: 'npm', name: 'lodash', version: '4.17.0', fixed: ['4.17.21'] }],
    })
    expect(main.projects.map((p: { name: string, findings: number }) => [p.name, p.findings])).toEqual([['Portail', 2], ['API', 1]])
    expect(main.projects[0].owners).toEqual(['@v-dev'])
    expect(r.data.items[1]).toMatchObject({ risk: ['weaponized'], maturity: 2, components: [{ ecosystem: 'maven', name: 'org.apache.logging:log4j-core' }] })
    expect(r.data.items[2]).toMatchObject({ risk: ['malicious'] })
    expect(r.data.items[3]).toMatchObject({ risk: [], kev: false })
    // Haut risque seulement ; recherche par alias, par composant.
    const high = await h.call('/api/veille?risk=high', { client: other })
    expect(high.data.items.map((i: { key: string }) => i.key).sort((a: string, b: string) => a.localeCompare(b))).toEqual(['CVE-2026-1001', 'CVE-2026-1002', 'MAL-2026-0001'])
    expect((await h.call('/api/veille?q=ghsa-xxxx', { client: other })).data.items.map((i: { key: string }) => i.key)).toEqual(['CVE-2026-1001'])
    expect((await h.call('/api/veille?q=log4j', { client: other })).data.items.map((i: { key: string }) => i.key)).toEqual(['CVE-2026-1002'])
    expect((await h.call(`/api/veille?project_id=${projects.api}&sort=risk`, { client: other })).data.items.map((i: { key: string, findings: number }) => [i.key, i.findings]))
      .toEqual([['CVE-2026-1001', 1], ['MAL-2026-0001', 1], ['CVE-2026-1003', 1]])
    expect((await h.call('/api/veille?days=5', { client: other })).status).toBe(400)
    expect((await h.call('/api/veille?q=x', { client: other })).status).toBe(400)
    // Fenêtre : un résultat ancien sans nouvelle de l'avis sort du fil.
    await h.db.pool.query(`UPDATE findings SET created_at = now() - interval '60 days' WHERE id = $1`, [f.calm])
    expect((await h.call('/api/veille', { client: other })).data.items.map((i: { key: string }) => i.key)).not.toContain('CVE-2026-1003')
    expect((await h.call('/api/veille?days=90', { client: other })).data.items.map((i: { key: string }) => i.key)).toContain('CVE-2026-1003')
  })

  it('« ce qui me touche » : CODEOWNERS et composants ou éditeurs suivis', async () => {
    const mine = await h.call('/api/veille?mine=true', { client: dev })
    expect(mine.data.items.map((i: { key: string, findings: number, mine: boolean }) => [i.key, i.findings, i.mine])).toEqual([['CVE-2026-1001', 2, true]])
    expect((await h.call('/api/veille?mine=true', { client: other })).data.items).toEqual([])
    // Suivi d'un éditeur (groupe Maven) : préfixe du nom, « : » ramené à « / ».
    const w = await h.call('/api/veille/watches', { method: 'POST', client: other, json: { kind: 'vendor', ecosystem: 'maven', name: 'Org.Apache.Logging' } })
    expect(w.status).toBe(201)
    expect(w.data).toMatchObject({ kind: 'vendor', ecosystem: 'maven', name: 'org.apache.logging' })
    const again = await h.call('/api/veille/watches', { method: 'POST', client: other, json: { kind: 'vendor', ecosystem: 'Maven', name: 'org.apache.logging' } })
    expect(again.data.id).toBe(w.data.id)
    expect((await h.call('/api/veille?mine=true', { client: other })).data.items.map((i: { key: string }) => i.key)).toEqual(['CVE-2026-1002'])
    // Validation, liste personnelle, suppression de ses seuls suivis.
    expect((await h.call('/api/veille/watches', { method: 'POST', client: other, json: { kind: 'vendor', name: 'a b' } })).status).toBe(400)
    expect((await h.call('/api/veille/watches', { method: 'POST', client: other, json: { kind: 'produit', name: 'x' } })).status).toBe(400)
    expect((await h.call('/api/veille/watches', { client: dev })).data.items).toEqual([])
    expect((await h.call('/api/veille/watches', { client: other })).data.items).toHaveLength(1)
    expect((await h.call(`/api/veille/watches/${w.data.id}`, { method: 'DELETE', client: dev })).status).toBe(404)
    expect((await h.call(`/api/veille/watches/${w.data.id}`, { method: 'DELETE', client: other })).data).toEqual({ ok: true })
    expect((await h.call('/api/veille/watches', { client: other })).data.items).toEqual([])
    expect((await q(`SELECT action FROM audit_log WHERE action LIKE 'veille.%' ORDER BY id`)).map(a => a.action)).toEqual(['veille.watch', 'veille.unwatch'])
  })

  it('alerte : reprise silencieuse à la mise en service, puis rien de nouveau', async () => {
    // Par lots de 2 : la reprise va jusqu'au bout avant la mise en service (aucune rafale ensuite).
    expect(await veilleAlertPass(h.db.pool, { limit: 2 })).toEqual({ baseline: 5, alerted: 0, notified: 0, failed: 0 })
    expect((await q<{ value: { baseline: number } }>(`SELECT value FROM appliance_settings WHERE key = $1`, [ALERTS_STARTED_KEY]))[0]!.value.baseline).toBe(5)
    expect(await q(`SELECT 1 FROM veille_alerts WHERE NOT baseline`)).toEqual([])
    expect(await deliveries()).toEqual([])
    expect(await pass()).toEqual({ baseline: 0, alerted: 0, notified: 0, failed: 0 })
    // La reprise n'apparaît pas comme une alerte sur la page.
    expect((await h.call('/api/veille', { client: dev })).data.items[0].alerted_at).toBeNull()
  })

  it('avis nouveau : administrateurs et responsables, pas les autres ; raison nouvelle : nouvelle alerte', async () => {
    f.axios = await finding('portail', { vuln_ids: ['CVE-2026-1004'], rule_id: 'CVE-2026-1004', package: pkg('axios', '1.0.0', ['1.0.1']), owners: ['@V-Dev'], title: 'Requête forgée' })
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, nuclei) VALUES ('CVE-2026-1004', '{"nuclei": 1}')`)
    expect(await pass()).toEqual({ baseline: 0, alerted: 1, notified: 1, failed: 0 })
    const d = await deliveries('CVE-2026-1004')
    expect(d.map(x => Number(x.user_id))).toEqual([ids['v-admin'], ids['v-dev']])
    expect(d[0]!.dedup_key).toMatch(new RegExp(`^veille\\.alert:${projects.portail}:CVE-2026-1004:weaponized:\\d{4}-\\d{2}-\\d{2}$`))
    expect(d[0]!.data).toMatchObject({
      title: 'CVE-2026-1004', link: '/veille?q=CVE-2026-1004',
      facts: { advisory: 'CVE-2026-1004', reasons: 'weaponized', maturity: 2 },
      items: [{ kind: 'finding', id: f.axios, label: 'axios@1.0.0 · Requête forgée', detail: '→ 1.0.1' }],
    })
    expect(await pass()).toEqual({ baseline: 0, alerted: 0, notified: 0, failed: 0 })
    // Exploitation avérée ensuite : nouvelle alerte, raisons réunies.
    await h.db.pool.query(`UPDATE vuln_intel SET kev = true, kev_added = '2026-12-12' WHERE vuln_id = 'CVE-2026-1004'`)
    expect(await pass()).toEqual({ baseline: 0, alerted: 1, notified: 1, failed: 0 })
    expect((await deliveries('CVE-2026-1004')).map(x => x.dedup_key.split(':')[3])).toEqual(['weaponized', 'exploited', 'weaponized', 'exploited'])
    expect((await q<{ reasons: string[] }>(`SELECT reasons FROM veille_alerts WHERE finding_id = $1`, [f.axios]))[0]!.reasons).toEqual(['exploited', 'weaponized'])
    expect(await pass()).toEqual({ baseline: 0, alerted: 0, notified: 0, failed: 0 })
    const page = (await h.call('/api/veille?q=CVE-2026-1004', { client: dev })).data.items[0]
    expect(page).toMatchObject({ key: 'CVE-2026-1004', risk: ['exploited'], mine: true, alerted_at: expect.any(String) })
  })

  it('même avis par deux outils : une alerte ; composant suivi : la personne qui le suit', async () => {
    const w = await h.call('/api/veille/watches', { method: 'POST', client: other, json: { kind: 'component', ecosystem: 'npm', name: 'left-pad' } })
    expect(w.status).toBe(201)
    f.lp1 = await finding('api', { vuln_ids: ['GHSA-aaaa-bbbb-cccc', 'CVE-2026-1005'], rule_id: 'GHSA-aaaa-bbbb-cccc', package: pkg('left-pad') })
    f.lp2 = await finding('api', { tool: 'trivy', vuln_ids: ['CVE-2026-1005'], rule_id: 'CVE-2026-1005', package: pkg('left-pad') })
    // Alias connus de la veille seulement (EUVD) : rattachés à l'avis, cherchables.
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev, aliases) VALUES ('CVE-2026-1005', true, '{EUVD-2026-0005}')`)
    expect(await pass()).toEqual({ baseline: 0, alerted: 2, notified: 1, failed: 0 })
    const d = await deliveries('CVE-2026-1005')
    expect(d.map(x => Number(x.user_id))).toEqual([ids['v-admin'], ids['v-other']])
    expect(d[0]!.data.facts).toMatchObject({ advisory: 'CVE-2026-1005', aliases: 'GHSA-aaaa-bbbb-cccc, EUVD-2026-0005', reasons: 'exploited' })
    expect(d[0]!.data.items).toHaveLength(2)
    expect((await h.call('/api/veille?q=euvd-2026-0005', { client: other })).data.items.map((i: { key: string, findings: number }) => [i.key, i.findings])).toEqual([['CVE-2026-1005', 2]])
  })

  it('MAL- seul : enregistré sans notification ; avis retiré : ignoré ; corrigé : alerte oubliée', async () => {
    f.mal2 = await finding('portail', { vuln_ids: ['MAL-2026-0002'], rule_id: 'MAL-2026-0002', malicious: true, severity: 'critical', package: pkg('typo-pkg') })
    expect(await pass()).toEqual({ baseline: 0, alerted: 1, notified: 0, failed: 0 })
    expect((await q<{ baseline: boolean, reasons: string[] }>(`SELECT baseline, reasons FROM veille_alerts WHERE finding_id = $1`, [f.mal2]))[0]).toEqual({ baseline: false, reasons: ['malicious'] })
    f.gone = await finding('portail', { vuln_ids: ['CVE-2026-1006'], rule_id: 'CVE-2026-1006', package: pkg('old-lib') })
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev) VALUES ('CVE-2026-1006', true)`)
    await h.db.pool.query(`INSERT INTO advisories_withdrawn (source, advisory_id, ecosystem) VALUES ('osv', 'CVE-2026-1006', 'npm')`)
    expect(await pass()).toEqual({ baseline: 0, alerted: 0, notified: 0, failed: 0 })
    expect((await h.call('/api/veille?q=CVE-2026-1006', { client: dev })).data.items[0]).toMatchObject({ withdrawn: true, risk: [] })
    // Corrigé : l'alerte est oubliée ; le même avis qui revient alerte de nouveau.
    await h.db.pool.query(`UPDATE findings SET status = 'fixed' WHERE id = $1`, [f.axios])
    await pass()
    expect(await q(`SELECT 1 FROM veille_alerts WHERE finding_id = $1`, [f.axios])).toEqual([])
    await h.db.pool.query(`UPDATE findings SET status = 'new' WHERE id = $1`, [f.axios])
    // Même jour : alerte enregistrée, notification déjà faite aujourd'hui (une par jour au plus).
    expect(await pass()).toEqual({ baseline: 0, alerted: 1, notified: 0, failed: 0 })
    await h.db.pool.query(`UPDATE findings SET status = 'fixed' WHERE id = $1`, [f.axios])
    await pass()
    await h.db.pool.query(`UPDATE findings SET status = 'new' WHERE id = $1`, [f.axios])
    const tomorrow = new Date(Date.now() + 86_400_000)
    expect(await veilleAlertPass(h.db.pool, { now: tomorrow })).toEqual({ baseline: 0, alerted: 1, notified: 1, failed: 0 })
    // Projet archivé : hors du fil et de l'alerte.
    await h.db.pool.query(`UPDATE projects SET archived_at = now() WHERE id = $1`, [projects.api])
    expect((await h.call('/api/veille?days=365', { client: admin })).data.items.flatMap((i: { projects: { name: string }[] }) => i.projects.map(p => p.name))).not.toContain('API')
    await h.db.pool.query(`UPDATE projects SET archived_at = NULL WHERE id = $1`, [projects.api])
  })

  it('envoi en échec : alerte non enregistrée, reprise à la passe suivante', async () => {
    f.retry = await finding('portail', { vuln_ids: ['CVE-2026-1009'], rule_id: 'CVE-2026-1009', package: pkg('retry-lib') })
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev) VALUES ('CVE-2026-1009', true)`)
    await h.db.pool.query(`ALTER TABLE notification_deliveries ADD CONSTRAINT test_echec CHECK (dedup_key NOT LIKE '%CVE-2026-1009%') NOT VALID`)
    try {
      expect(await pass()).toEqual({ baseline: 0, alerted: 0, notified: 0, failed: 1 })
      expect(await q(`SELECT 1 FROM veille_alerts WHERE finding_id = $1`, [f.retry])).toEqual([])
    }
    finally {
      await h.db.pool.query(`ALTER TABLE notification_deliveries DROP CONSTRAINT test_echec`)
    }
    expect(await pass()).toEqual({ baseline: 0, alerted: 1, notified: 1, failed: 0 })
    expect((await deliveries('CVE-2026-1009')).map(x => Number(x.user_id))).toEqual([ids['v-admin']])
  })

  it('avis qui touche plusieurs projets : envois regroupés en un message par destinataire', async () => {
    f.multi1 = await finding('portail', { vuln_ids: ['CVE-2026-1008'], rule_id: 'CVE-2026-1008', package: pkg('multi-lib') })
    f.multi2 = await finding('api', { vuln_ids: ['CVE-2026-1008'], rule_id: 'CVE-2026-1008', package: pkg('multi-lib') })
    await h.db.pool.query(`INSERT INTO vuln_intel (vuln_id, kev) VALUES ('CVE-2026-1008', true)`)
    expect(await pass()).toEqual({ baseline: 0, alerted: 2, notified: 2, failed: 0 })
    const rows = await q<{ project_id: string, later: boolean, at: string }>(
      `SELECT project_id::text, next_attempt_at > now() + interval '1 minute' AS later, next_attempt_at::text AS at
         FROM notification_deliveries WHERE event = 'veille.alert' AND dedup_key LIKE '%CVE-2026-1008%' AND user_id = $1 ORDER BY project_id`, [ids['v-admin']])
    expect(rows).toHaveLength(2)
    // Même fenêtre de regroupement, tous projets confondus : un seul message.
    expect(rows.every(r => r.later)).toBe(true)
    expect(rows[0]!.at).toBe(rows[1]!.at)
  })

  it('portée d’un abonnement changée par la personne ; 200 suivis au plus', async () => {
    const scope = async () => (await q<{ scope: string }>(`SELECT scope FROM notification_subscriptions WHERE user_id = $1 AND event = 'veille.alert'`, [ids['v-dev']])).map(r => r.scope)
    expect(await scope()).toEqual(['mine'])
    expect((await h.call('/api/notifications/me', { method: 'POST', client: dev, json: { events: ['veille.alert'], scope: 'all' } })).data.created).toBe(1)
    expect(await scope()).toEqual(['all'])
    expect((await h.call('/api/notifications/me', { method: 'POST', client: dev, json: { events: ['veille.alert'], scope: 'all' } })).data.created).toBe(0)
    expect((await h.call('/api/notifications/me', { method: 'POST', client: dev, json: { events: ['veille.alert'], scope: 'mine' } })).data.created).toBe(1)
    expect(await scope()).toEqual(['mine'])
    await h.db.pool.query(
      `INSERT INTO veille_watches (user_id, kind, ecosystem, name) SELECT $1, 'component', 'npm', 'paquet-' || n FROM generate_series(1, 200) n`, [ids['v-dev']])
    const full = await h.call('/api/veille/watches', { method: 'POST', client: dev, json: { kind: 'component', name: 'encore-un' } })
    expect(full).toMatchObject({ status: 409, data: { data: { reason: 'E_TOO_MANY_WATCHES' } } })
    // Un suivi déjà présent reste rendu, même à la limite.
    expect((await h.call('/api/veille/watches', { method: 'POST', client: dev, json: { kind: 'component', ecosystem: 'npm', name: 'paquet-7' } })).status).toBe(201)
    await h.db.pool.query(`DELETE FROM veille_watches WHERE user_id = $1`, [ids['v-dev']])
  })

  it('couverture : sources actives par écosystème, composants sans source, trou de l’analyse', async () => {
    const comp = (project: 'portail' | 'api', eco: string, name: string, version: string) => h.db.pool.query(
      `INSERT INTO sbom_components (scan_id, project_id, purl, ecosystem, name, version) VALUES ($1, $2, $3, $4, $5, $6)`,
      [scans[project], projects[project], `pkg:${eco}/${name}@${version}`, eco, name, version])
    await comp('portail', 'npm', 'lodash', '4.17.0')
    await comp('portail', 'deb', 'openssl', '3.0.2')
    await comp('api', 'npm', 'lodash', '4.17.0')
    await comp('api', 'hackage', 'aeson', '2.1.0')
    // 1.3.6 (W19) : dates récentes, une base plus vieille que son seuil ne couvre plus rien.
    const recent = new Date(Date.now() - 3_600_000).toISOString()
    await h.setModules({
      modules: [
        { id: 'osv-scanner', version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null },
        { id: 'osv-db', version: '1.0.0', type: 'feed', status: 'healthy', enabled: true, installed_at: null },
        { id: 'trivy', version: '1.0.0', type: 'scanner', status: 'healthy', enabled: false, installed_at: null },
      ],
      operations: [],
      feeds: [
        { id: 'osv-db', updated_at: recent, size_mb: 1, status: 'stale' },
        { id: 'trivy-db', updated_at: recent, size_mb: 1, status: 'ok' },
      ],
    }, { version: 1, modules: [] })
    expect((await h.call('/api/veille/coverage')).status).toBe(401)
    const c = await h.call('/api/veille/coverage', { client: dev })
    expect(c.status).toBe(200)
    expect(c.data.sources.map((s: { id: string, active: boolean, scanner_active: boolean }) => [s.id, s.active, s.scanner_active]))
      .toEqual([['osv', true, true], ['trivy', false, false], ['grype', false, false], ['nvd', false, true]])
    // Sans index du catalogue : écosystèmes OSV inconnus, donc rien de couvert — jamais compté sain.
    expect(c.data.totals).toEqual({ components: 3, covered: 0, uncovered: 3 })
    // Écosystèmes choisis dans les options du module osv-db.
    await h.setModules({
      modules: [
        { id: 'osv-scanner', version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null },
        { id: 'osv-db', version: '1.0.0', type: 'feed', status: 'healthy', enabled: true, installed_at: null, options: { ecosystems: ['npm', 'Debian:12'] } },
      ],
      operations: [],
      feeds: [{ id: 'osv-db', updated_at: recent, size_mb: 1, status: 'ok' }],
    }, { version: 1, modules: [] })
    const c2 = (await h.call('/api/veille/coverage', { client: dev })).data
    expect(c2.totals).toEqual({ components: 3, covered: 2, uncovered: 1 })
    expect(c2.ecosystems.map((e: { type: string, components: number, projects: number, sources: string[] }) => [e.type, e.components, e.projects, e.sources]))
      .toEqual([['deb', 1, 1, ['osv']], ['hackage', 1, 1, []], ['npm', 1, 2, ['osv']]])
    expect(c2.uncovered.items).toEqual([{ purl: 'pkg:hackage/aeson@2.1.0', ecosystem: 'hackage', name: 'aeson', version: '2.1.0', projects: [{ id: projects.api, name: 'API' }] }])
    expect(c2.projects.map((p: { name: string, components: number, uncovered: number }) => [p.name, p.components, p.uncovered])).toEqual([['API', 2, 1], ['Portail', 2, 0]])
    // Trou de couverture G15 de l'analyse, retiré quand tout est couvert.
    expect(await recordWatchCoverage(h.db.pool, { scanId: scans.api })).toBe(1)
    const gaps = async (scan: string) => (await q<{ coverage: { gaps?: { kind: string }[] } | null }>(`SELECT coverage FROM scans WHERE id = $1`, [scan]))[0]!.coverage?.gaps ?? []
    expect(await gaps(scans.api)).toEqual([{ kind: 'watch-uncovered', count: 1, types: { hackage: 1 }, sample: ['hackage/aeson'] }])
    // 1.3.6 (W19, G16) : bases de veille figées une fois pour l'analyse, lues par le gate.
    const snap = [{ id: 'osv-db', updated_at: recent, max_age_days: null }]
    const watchFeeds = async (scan: string) => (await q<{ watch_feeds: unknown }>(`SELECT watch_feeds FROM scans WHERE id = $1`, [scan]))[0]!.watch_feeds
    expect(await watchFeeds(scans.api)).toEqual(snap)
    expect((await loadGateInput(h.db.pool, scans.api)).input.watchFeeds).toEqual(snap)
    expect(await recordWatchCoverage(h.db.pool, { scanId: scans.portail })).toBe(0)
    expect((await gaps(scans.portail)).filter(g => g.kind === 'watch-uncovered')).toEqual([])
    await h.db.pool.query(`DELETE FROM sbom_components WHERE ecosystem = 'hackage'`)
    expect(await recordWatchCoverage(h.db.pool, { scanId: scans.api })).toBe(0)
    expect((await gaps(scans.api)).filter(g => g.kind === 'watch-uncovered')).toEqual([])
    // 1.3.6 (W19) : base trop ancienne pour son seuil, plus rien de couvert, vue « Sources » qui le signale.
    await h.setModules({
      modules: [
        { id: 'osv-scanner', version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null },
        { id: 'osv-db', version: '1.0.0', type: 'feed', status: 'healthy', enabled: true, installed_at: null, options: { ecosystems: ['npm', 'Debian:12'] } },
      ],
      operations: [],
      feeds: [{ id: 'osv-db', updated_at: new Date(Date.now() - 10 * 86_400_000).toISOString(), size_mb: 1, status: 'ok', max_age_days: 7, origin: 'bundle' }],
    }, { version: 1, modules: [] })
    const c3 = (await h.call('/api/veille/coverage', { client: dev })).data
    expect(c3.sources.find((s: { id: string }) => s.id === 'osv')).toMatchObject({ active: false, fresh: false, age_days: 10, max_age_days: 7 })
    expect(c3.totals).toEqual({ components: 2, covered: 0, uncovered: 2 })
    // L'instantané n'est jamais réécrit (G11) : la base vieillie ne change pas l'analyse déjà faite.
    await recordWatchCoverage(h.db.pool, { scanId: scans.api })
    expect(await watchFeeds(scans.api)).toEqual(snap)
    expect((await h.call('/api/veille/sources')).status).toBe(401)
    const src = await h.call('/api/veille/sources', { client: dev })
    expect(src.status).toBe(200)
    expect(src.data.sources.find((s: { id: string }) => s.id === 'osv-db')).toMatchObject({ installed: true, status: 'ok', age_days: 10, max_age_days: 7, fresh: false, origin: 'bundle' })
    expect(src.data.stale).toEqual(['osv-db'])
    expect(src.data.offline).toBe(true)
  })
})
