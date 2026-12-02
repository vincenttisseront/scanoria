// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vue consolidée de la semaine (1.1.3) contre un vrai PostgreSQL : lundi
// 7 h, une synthèse par portée (toute l'appliance, projet), un seul envoi
// par semaine, aucun arriéré, CSV complet joint au courriel, webhook signé
// avec les problèmes les plus graves.

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { deliverDue, type SenderDeps } from '../../server/notify/sender'
import type { RenderedEmail } from '../../server/notify/render'
import { weekStart, weeklyExportTick, weeklyFileName } from '../../server/reports/weekly'
import { admissibleRows } from '../../server/reports/consolidated'
import type { FindingRow } from '../../server/findings/triage'

interface Sent { kind: 'email' | 'webhook', mail?: RenderedEmail, body?: string }

describe.skipIf(!DATABASE_URL)('vue consolidée de la semaine (PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let projectId: string
  let otherId: string
  const sent: Sent[] = []
  const deps: SenderDeps = {
    sendEmail: async (_cfg, _password, _to, mail) => {
      sent.push({ kind: 'email', mail })
    },
    postWebhook: async (_cfg, _headers, body) => {
      sent.push({ kind: 'webhook', body })
      return 200
    },
    consoleUrl: async () => 'https://analyse.exemple.test',
    aiEnabled: async () => false,
    now: () => Date.now(),
  }
  const q = <T = Record<string, unknown>>(sql: string, p: unknown[] = []) => h.db.pool.query(sql, p).then(r => r.rows as T[])
  const drain = async () => {
    await h.db.pool.query(`UPDATE notification_deliveries SET next_attempt_at = now() WHERE status IN ('pending', 'failed')`)
    return deliverDue(h.db.pool, deps)
  }
  // Un lundi 9 h, heure locale, et le dimanche qui le précède.
  const monday = new Date(2026, 11, 7, 9, 0, 0)
  const sundayBefore = new Date(2026, 11, 6, 22, 0, 0)

  async function finding(project: string, severity: string, title: string, tool = 'semgrep', status = 'new') {
    await h.db.pool.query(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, start_line, status)
       VALUES ($1, $2, $3, 'r1', 'sast', $4, $5, 'src/app.js', 3, $6)`,
      [project, randomBytes(32).toString('hex'), tool, severity, title, status])
  }

  beforeAll(async () => {
    h = await startHarness('weekly')
    admin = await h.login('w-admin', 'admin')
    const mk = async (slug: string) => (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ($1, $1, 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`, [slug]))[0]!.id
    projectId = await mk('portail')
    otherId = await mk('paie')
    await finding(projectId, 'critical', 'Injection SQL')
    await finding(projectId, 'low', 'Variable inutilisée')
    await finding(projectId, 'high', 'Déjà corrigé', 'semgrep', 'fixed')
    await finding(otherId, 'high', 'Désérialisation =cmd|calc', 'bandit')
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  it('semaine ISO et lundi 7 h', () => {
    expect(weekStart(monday).week).toBe('2026-W50')
    expect(weekStart(monday).at.getDay()).toBe(1)
    expect(weekStart(monday).at.getHours()).toBe(7)
    expect(weekStart(new Date(2026, 0, 1, 12)).week).toBe('2026-W01')
    // Changement d'année : le vendredi 1er janvier 2027 est dans la semaine 53 de 2026.
    expect(weekStart(new Date(2027, 0, 1, 12)).week).toBe('2026-W53')
    expect(weekStart(new Date(2027, 0, 4, 8)).week).toBe('2027-W01')
    expect(weeklyFileName('2026-W50', 'mon projet')).toBe('scanoria-vue-consolidee-mon_projet-2026-W50.csv')
  })

  it('groupe recoupé mixte (§ 3.5) : un membre IA non confirmé ne compte jamais, un scanner confirmé garde la ligne', async () => {
    const ins = async (tool: string, origin: string) => (await q<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, status, origin)
       VALUES ($1, $2, $3, 'r', 'sast', 'high', 'Groupe', 'new', $4) RETURNING id::text`,
      [otherId, randomBytes(32).toString('hex'), tool, origin]))[0]!.id
    const ai = await ins('vulnhuntr', 'ai')
    const scanner = await ins('bandit', 'module')
    const members = [{ id: ai, tool: 'vulnhuntr', severity: 'high', status: 'new' }, { id: scanner, tool: 'bandit', severity: 'high', status: 'new' }]
    const row = (id: string, tool: string) => ({ id, tool, severity: 'high', status: 'new', origin: tool === 'vulnhuntr' ? 'ai' : 'module', group: { key: 'k', project_id: otherId, confirmations: 2, tools: ['bandit', 'vulnhuntr'], size: 2, members } }) as unknown as FindingRow
    // Représentant IA non confirmé : la ligne reste, portée par le scanner seul.
    const [a] = await admissibleRows(h.db.pool, [row(ai, 'vulnhuntr')])
    expect(a!.group).toMatchObject({ tools: ['bandit'], confirmations: 1, size: 1 })
    expect(a!.tool).toBe('bandit')
    // Représentant scanner : l'outil IA n'est pas compté.
    const [b] = await admissibleRows(h.db.pool, [row(scanner, 'bandit')])
    expect(b!.group!.tools).toEqual(['bandit'])
    // Résultat IA seul, non confirmé : retiré ; confirmé : gardé.
    const lone = { ...row(ai, 'vulnhuntr'), group: null } as FindingRow
    expect(await admissibleRows(h.db.pool, [lone])).toEqual([])
    await h.db.pool.query(`UPDATE findings SET ai_confirmed_at = now() WHERE id = $1`, [ai])
    expect(await admissibleRows(h.db.pool, [lone])).toHaveLength(1)
    await h.db.pool.query(`DELETE FROM findings WHERE id = ANY($1::uuid[])`, [[ai, scanner]])
  })

  it('abonnements : toute l\'appliance (courriel) et un projet (webhook), une synthèse par portée', async () => {
    const smtp = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'smtp', name: 'Courriel', config: { host: '127.0.0.1', port: 1, from: 'scanoria@exemple.test', to: ['secu@exemple.test'] } } })
    expect(smtp.status).toBe(201)
    const hook = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'webhook', name: 'Webhook', config: { url: 'https://hooks.exemple.test/hebdo' } } })
    expect(hook.status).toBe(201)
    expect((await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: smtp.data.id, events: ['findings.weekly'] } })).status).toBe(200)
    expect((await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: hook.data.id, events: ['findings.weekly'], project_id: projectId } })).status).toBe(200)
    // Abonnements créés « après » le lundi de test : on les date d'avant pour cette semaine-là.
    await h.db.pool.query(`UPDATE notification_subscriptions SET created_at = $1 WHERE event = 'findings.weekly'`, [new Date(2026, 11, 1)])

    // Semaine précédente : abonnements créés après son lundi, aucun arriéré.
    expect(await weeklyExportTick(h.db.pool, sundayBefore, { force: true })).toBe(0)
    expect(await weeklyExportTick(h.db.pool, new Date(2026, 11, 7, 6, 0, 0), { force: true })).toBe(0) // lundi avant 7 h
    expect(await weeklyExportTick(h.db.pool, monday, { force: true })).toBe(2)
    expect(await weeklyExportTick(h.db.pool, new Date(2026, 11, 9, 9, 0, 0), { force: true })).toBe(0) // une fois par semaine
    const rows = await q<{ dedup_key: string, channel_id: string }>(`SELECT dedup_key, channel_id::text FROM notification_deliveries ORDER BY dedup_key`)
    expect(rows.map(r => r.dedup_key).sort()).toEqual([`findings.weekly:2026-W50:${projectId}`, 'findings.weekly:2026-W50:all'].sort())
    // Portée exacte : l'abonné à toute l'appliance ne reçoit pas la synthèse du projet, et inversement.
    expect(rows.find(r => r.dedup_key.endsWith('all'))!.channel_id).toBe(smtp.data.id)
    expect(rows.find(r => r.dedup_key.endsWith(projectId))!.channel_id).toBe(hook.data.id)

    await drain()
    const mail = sent.find(s => s.kind === 'email')!.mail!
    expect(mail.subject).toContain('Vue consolidée de la semaine')
    expect(mail.text).toContain('Problèmes ouverts : 3')
    expect(mail.text).toContain('[critical] portail · Injection SQL')
    const csv = mail.attachments![0]!
    expect(csv.filename).toBe('scanoria-vue-consolidee-2026-W50.csv')
    expect(csv.contentType).toContain('text/csv')
    const lines = csv.content.replace(/^\uFEFF/, '').trimEnd().split('\r\n')
    expect(lines).toHaveLength(4) // en-tête + 3 problèmes ouverts (le corrigé n'y est pas)
    expect(lines[0]).toContain(';')
    // Formule de tableur neutralisée (CWE-1236).
    expect(csv.content).toContain('"Désérialisation =cmd|calc"')
    expect(csv.content).not.toContain('Déjà corrigé')

    const body = JSON.parse(sent.find(s => s.kind === 'webhook')!.body!)
    expect(body.event).toBe('findings.weekly')
    expect(body.items[0].facts).toMatchObject({ week: '2026-W50', open: 2, open_critical: 1 })
    expect(body.items[0].items.map((i: { label: string }) => i.label)).toEqual(['Injection SQL', 'Variable inutilisée'])
    expect(body.items[0].url).toBe(`https://analyse.exemple.test/findings?project_id=${projectId}`)
  })
  it('nom du fichier nettoyé ; abonné inactif : aucun envoi, nouvel essai 15 min plus tard seulement', async () => {
    expect(weeklyFileName('2026-W50', 'mon projet/../x')).toBe('scanoria-vue-consolidee-mon_projet_.._x-2026-W50.csv')
    expect(weeklyFileName('2026-W50', null)).toBe('scanoria-vue-consolidee-2026-W50.csv')
    const other = await h.login('w-admin2', 'admin')
    const ch = await h.call('/api/notifications/channels', { method: 'POST', client: other, json: { kind: 'webhook', name: 'Paie', config: { url: 'https://hooks.exemple.test/paie' } } })
    expect(ch.status).toBe(201)
    expect((await h.call('/api/notifications/subscriptions', { method: 'POST', client: other, json: { channel_id: ch.data.id, events: ['findings.weekly'], project_id: otherId } })).status).toBe(200)
    await h.db.pool.query(`UPDATE notification_subscriptions SET created_at = $1 WHERE event = 'findings.weekly'`, [new Date(2026, 11, 1)])
    // Abonnement personnel (destinataire nommé) d'un compte désactivé : jamais servi.
    await h.db.pool.query(`UPDATE notification_subscriptions SET user_id = (SELECT id FROM users WHERE username = 'w-admin2') WHERE channel_id = $1`, [ch.data.id])
    await h.db.pool.query(`UPDATE users SET is_active = false WHERE username = 'w-admin2'`)
    const tue = new Date(2026, 11, 8, 9, 0, 0)
    expect(await weeklyExportTick(h.db.pool, tue, { force: true })).toBe(0)
    await h.db.pool.query(`UPDATE users SET is_active = true WHERE username = 'w-admin2'`)
    // Dans les 15 minutes : la portée n'est pas relevée de nouveau.
    expect(await weeklyExportTick(h.db.pool, new Date(tue.getTime() + 5 * 60_000), { force: true })).toBe(0)
    expect(await weeklyExportTick(h.db.pool, new Date(tue.getTime() + 16 * 60_000), { force: true })).toBe(1)
    const keys = await q<{ dedup_key: string }>(`SELECT dedup_key FROM notification_deliveries WHERE channel_id = $1`, [ch.data.id])
    expect(keys.map(k => k.dedup_key)).toEqual([`findings.weekly:2026-W50:${otherId}`])
  })
})
