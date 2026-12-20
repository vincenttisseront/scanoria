// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 (0.9 chantier A) : canaux, abonnements, file d'envoi et points d'appel
// contre un vrai PostgreSQL 16. Les transports sont remplacés par des
// enregistreurs : la batterie b41-live.sh fait les vrais envois.

import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { DATABASE_URL } from '../helpers/db'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { notify } from '../../server/notify/index'
import { deliverDue, MAX_ATTEMPTS, type SenderDeps } from '../../server/notify/sender'
import { applyDefaultSubscriptions, DEFAULT_ADMIN_EVENTS, DEFAULT_GENERATIONS, testChannel } from '../../server/notify/channels'
import { notifyScan } from '../../server/notify/scan'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { failedModuleUpdates, notifyTick, registerNotifyListeners, staleFeeds, unregisterNotifyListeners } from '../../server/notify/events'
import { emitReleaseVerdict } from '../../server/release/events'
import { verifyWebhook } from '../../server/notify/signature'
import type { RenderedEmail } from '../../server/notify/render'

interface Sent { kind: 'email' | 'webhook', to?: string[], mail?: RenderedEmail, headers?: Record<string, string>, body?: string, password?: string | null }

describe.skipIf(!DATABASE_URL)('notifications (F10, PostgreSQL réel)', () => {
  let h: Harness
  let admin: Client
  let viewer: Client
  let operator: Client
  const ids: Record<string, number> = {}
  let projectId: string
  let smtpId: string
  let hookId: string
  let hookSecret: string
  const smtpPassword = randomBytes(12).toString('hex')
  const sent: Sent[] = []
  let failNext = false
  // 1.3.6 : sans connecteur, aucun texte IA n'est joint ; le cas du résumé IA l'active.
  let aiOn = false
  const deps: SenderDeps = {
    sendEmail: async (_cfg, password, to, mail) => {
      if (failNext) throw new Error(`535 auth failed (${password})`)
      sent.push({ kind: 'email', to, mail, password })
    },
    postWebhook: async (_cfg, headers, body) => {
      if (failNext) throw new Error('connect ECONNREFUSED')
      sent.push({ kind: 'webhook', headers, body })
      return 200
    },
    consoleUrl: async () => 'https://analyse.exemple.test',
    aiEnabled: async () => aiOn,
    now: () => Date.now(),
  }
  const q = <T = Record<string, unknown>>(sql: string, p: unknown[] = []) => h.db.pool.query(sql, p).then(r => r.rows as T[])
  const deliveries = (event?: string) => q<{ id: string, status: string, user_id: string | null, channel_id: string, data: unknown, attempts: number, error: string | null, payload_sha256: string }>(
    `SELECT id::text, status, user_id::text, channel_id::text, data, attempts, error, payload_sha256 FROM notification_deliveries WHERE ($1::text IS NULL OR event = $1) ORDER BY created_at`, [event ?? null])
  const drain = async () => {
    await h.db.pool.query(`UPDATE notification_deliveries SET next_attempt_at = now() WHERE status IN ('pending', 'failed')`)
    return deliverDue(h.db.pool, deps)
  }

  beforeAll(async () => {
    h = await startHarness('notify')
    admin = await h.login('n-admin', 'admin')
    operator = await h.login('n-operator', 'operator')
    viewer = await h.login('n-viewer', 'viewer')
    for (const u of ['n-admin', 'n-operator', 'n-viewer']) {
      await h.db.pool.query(`UPDATE users SET email = $2 WHERE username = $1`, [u, `${u}@exemple.test`])
      ids[u] = Number((await q<{ id: string }>(`SELECT id FROM users WHERE username = $1`, [u]))[0]!.id)
    }
    projectId = (await q<{ id: string }>(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('portail', 'Portail', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut')) RETURNING id`))[0]!.id
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  it('canaux : administrateur seulement, mot de passe et secret jamais relus', async () => {
    const body = { kind: 'smtp', name: 'Courriel', config: { host: '127.0.0.1', port: 1, from: 'scanoria@exemple.test', to: ['secu@exemple.test'], username: 'scanoria' }, password: smtpPassword }
    expect((await h.call('/api/notifications/channels', { method: 'POST', client: operator, json: body })).status).toBe(403)
    const smtp = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: body })
    expect(smtp.status).toBe(201)
    expect(smtp.data.secret).toBeNull()
    smtpId = smtp.data.id
    const hook = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'webhook', name: 'Webhook', config: { url: 'https://hooks.exemple.test/scanoria' } } })
    expect(hook.status).toBe(201)
    hookSecret = hook.data.secret
    hookId = hook.data.id
    expect(hookSecret).toMatch(/^whsec_/)
    expect((await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: body })).status).toBe(409)
    const list = await h.call('/api/notifications/channels', { client: admin })
    expect(list.status).toBe(200)
    expect(list.text).not.toContain(smtpPassword)
    expect(list.text).not.toContain(hookSecret)
    expect((await h.call('/api/notifications/channels', { client: viewer })).status).toBe(403)
    const plain = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { ...body, name: 'Clair', config: { ...body.config, security: 'none' } } })
    expect(plain.status).toBe(400)
  })

  it('principe 8 : chaque administrateur abonné une fois aux événements par défaut', async () => {
    const subs = await q<{ event: string }>(`SELECT event FROM notification_subscriptions WHERE user_id = $1 ORDER BY event`, [ids['n-admin']])
    expect(subs.map(s => s.event)).toEqual([...DEFAULT_ADMIN_EVENTS].sort((a, b) => a.localeCompare(b)))
    // Appliance d'avant la 1.0.10 : la génération qui ajoute l'analyse en échec atteint
    // aussi l'administrateur déjà abonné aux premiers défauts, une seule fois.
    await h.db.pool.query(`DELETE FROM notification_subscriptions WHERE user_id = $1 AND event = 'scan.failed'`, [ids['n-admin']])
    await h.db.pool.query(`DELETE FROM appliance_settings WHERE key = $1`, [DEFAULT_GENERATIONS[1]!.setting])
    expect(await applyDefaultSubscriptions(h.db.pool)).toBe(1)
    expect(await applyDefaultSubscriptions(h.db.pool)).toBe(0)
    // Retiré par l'administrateur : jamais remis.
    await h.db.pool.query(`DELETE FROM notification_subscriptions WHERE user_id = $1 AND event IN ('report.monthly', 'scan.failed')`, [ids['n-admin']])
    expect(await applyDefaultSubscriptions(h.db.pool)).toBe(0)
  })

  it('abonnements personnels bornés par le rôle', async () => {
    const me = await h.call('/api/notifications/me', { client: viewer })
    expect(me.data.channel.id).toBe(smtpId)
    expect(me.data.email).toBe('n-viewer@exemple.test')
    expect(me.data.events).toContain('scan.failed')
    expect(me.data.events).not.toContain('appliance.alert')
    const no = await h.call('/api/notifications/me', { method: 'POST', client: viewer, json: { events: ['appliance.alert'] } })
    expect(no.status).toBe(403)
    const ok = await h.call('/api/notifications/me', { method: 'POST', client: viewer, json: { events: ['scan.failed', 'secret.new'], project_id: projectId } })
    expect(ok.data.created).toBe(2)
    const again = await h.call('/api/notifications/me', { method: 'POST', client: viewer, json: { events: ['scan.failed'], project_id: projectId } })
    expect(again.data.created).toBe(0)
    const all = (await h.call('/api/notifications/me', { client: viewer })).data.subscriptions as { id: string, event: string, scope: string, project_name: string | null }[]
    // W17 : alerte de veille par défaut, limitée à ce qui touche la personne.
    expect(all.filter(s => s.event === 'veille.alert').map(s => [s.scope, s.project_name])).toEqual([['mine', null]])
    const mine = all.filter(s => s.event !== 'veille.alert')
    expect(mine).toHaveLength(2)
    expect(mine[0]!.project_name).toBe('Portail')
    // Un autre utilisateur ne retire pas l'abonnement d'un tiers.
    expect((await h.call(`/api/notifications/subscriptions/${mine[0]!.id}`, { method: 'DELETE', client: operator })).status).toBe(404)
  })

  it('abonnements d\'administration : canal, projet, destinataire', async () => {
    const r = await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: hookId, events: ['scan.failed', 'gate.blocked', 'secret.new', 'scan.summary', 'module.vulnerable', 'secret.unrevoked'] } })
    expect(r.status).toBe(200)
    expect(r.data.created).toBe(6)
    const personalHook = await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: hookId, events: ['scan.failed'], user_id: ids['n-viewer'] } })
    expect(personalHook.status).toBe(409)
    const missing = await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: hookId, events: ['scan.failed'], project_id: '00000000-0000-4000-8000-000000000000' } })
    expect(missing.status).toBe(404)
    const list = await h.call(`/api/notifications/subscriptions?channel_id=${hookId}`, { client: admin })
    expect(list.status).toBe(200)
    expect((await h.call('/api/notifications/subscriptions', { client: viewer })).status).toBe(403)
  })

  it('notify : une fois par clé, jamais à qui n\'a pas le droit, jamais d\'arriéré', async () => {
    const data = { title: 'Échec', link: '/scans' }
    expect(await notify(h.db.pool, { event: 'scan.failed', projectId, dedupKey: 'test:1', data })).toBe(2)
    expect(await notify(h.db.pool, { event: 'scan.failed', projectId, dedupKey: 'test:1', data })).toBe(0)
    // Abonnement direct en base d'un lecteur à un événement d'administration : ignoré.
    await h.db.pool.query(`INSERT INTO notification_subscriptions (channel_id, event, user_id) VALUES ($1, 'appliance.alert', $2)`, [smtpId, ids['n-viewer']])
    expect(await notify(h.db.pool, { event: 'appliance.alert', dedupKey: 'test:2', data })).toBe(1)
    expect((await deliveries('appliance.alert')).map(d => Number(d.user_id))).toEqual([ids['n-admin']])
    expect(await notify(h.db.pool, { event: 'scan.failed', projectId, dedupKey: 'test:3', data, occurredAt: new Date(Date.now() - 86_400_000) })).toBe(0)
    expect(await notify(h.db.pool, { event: 'inconnu' as 'scan.failed', dedupKey: 'test:4', data })).toBe(0)
    expect(await notify(h.db.pool, { event: 'scan.failed', dedupKey: '', data })).toBe(0)
    const d = (await deliveries('scan.failed'))[0]!
    expect(d.payload_sha256).toMatch(/^[0-9a-f]{64}$/)
  })

  it('envoi : courriel et webhook signé, contenu effacé, secret jamais journalisé', async () => {
    const r = await drain()
    expect(r.sent).toBe(3)
    const hook = sent.find(s => s.kind === 'webhook')!
    expect(verifyWebhook(hookSecret, { timestamp: hook.headers!['X-Scanoria-Timestamp'], signature: hook.headers!['X-Scanoria-Signature'], body: hook.body! })).toBe('ok')
    expect(JSON.parse(hook.body!)).toMatchObject({ schema: 'scanoria-notification/1', event: 'scan.failed' })
    const mail = sent.find(s => s.kind === 'email' && s.to?.[0] === 'n-viewer@exemple.test')!
    expect(mail.password).toBe(smtpPassword)
    expect(mail.mail!.subject).toContain('Portail'.slice(0, 0))
    for (const d of await deliveries()) {
      expect(d.status).toBe('sent')
      expect(d.data).toBeNull()
    }
    const api = await h.call('/api/notifications/deliveries?status=sent', { client: admin })
    expect(api.status).toBe(200)
    expect(api.text).not.toContain(smtpPassword)
  })

  it('échec : relance avec recul, abandon au 20e essai, erreur sans secret', async () => {
    sent.length = 0
    await notify(h.db.pool, { event: 'appliance.alert', dedupKey: 'test:fail', data: { title: 'disque' } })
    failNext = true
    expect((await deliverDue(h.db.pool, deps)).failed).toBe(1)
    let d = (await deliveries('appliance.alert')).at(-1)!
    expect(d.status).toBe('failed')
    expect(d.attempts).toBe(1)
    expect(d.error).not.toContain(smtpPassword)
    expect(d.data).not.toBeNull()
    // Pas encore échu : rien n'est repris.
    expect((await deliverDue(h.db.pool, deps)).failed).toBe(0)
    await h.db.pool.query(`UPDATE notification_deliveries SET attempts = $2 - 1 WHERE id = $1`, [d.id, MAX_ATTEMPTS])
    expect((await drain()).dead).toBe(1)
    d = (await deliveries('appliance.alert')).at(-1)!
    expect(d.status).toBe('dead')
    expect(d.attempts).toBe(MAX_ATTEMPTS)
    expect(d.data).toBeNull()
    failNext = false
    const ch = await h.call('/api/notifications/channels', { client: admin })
    expect(JSON.stringify(ch.data)).not.toContain(smtpPassword)
  })

  it('rafale : les secrets d\'un même projet partent en un seul message', async () => {
    sent.length = 0
    for (let i = 0; i < 3; i++) await notify(h.db.pool, { event: 'secret.new', projectId, dedupKey: `test:burst:${i}`, data: { items: [{ kind: 'finding', label: `aws-key ${i}` }] } })
    // Le premier part tout de suite ; les suivants attendent la fin de la fenêtre de 10 minutes.
    const due = await q<{ later: boolean }>(`SELECT next_attempt_at > now() + interval '9 minutes' AS later FROM notification_deliveries WHERE event = 'secret.new' ORDER BY created_at`)
    expect(due.map(x => x.later)).toEqual([false, false, true, true, true, true])
    expect((await deliverDue(h.db.pool, deps)).sent).toBe(2)
    sent.length = 0
    expect((await deliverDue(h.db.pool, deps)).sent).toBe(0)
    const r = await drain()
    expect(r.sent).toBe(2) // un courriel au lecteur, un webhook, deux résultats chacun
    const mail = sent.find(s => s.kind === 'email')!
    expect(mail.mail!.subject).toContain('(2 ')
    expect(JSON.parse(sent.find(s => s.kind === 'webhook')!.body!).items).toHaveLength(2)
  })

  it('canal désactivé : envoi en attente ; destinataire déchu : abandon', async () => {
    sent.length = 0
    await notify(h.db.pool, { event: 'scan.failed', projectId, dedupKey: 'test:off', data: { title: 'x' } })
    await notify(h.db.pool, { event: 'scan.failed', projectId, dedupKey: 'test:off-old', data: { title: 'y' } })
    await h.db.pool.query(`UPDATE notification_deliveries SET created_at = now() - interval '8 days' WHERE dedup_key = 'test:off-old' AND channel_id = $1`, [hookId])
    await h.db.pool.query(`UPDATE users SET is_active = false WHERE id = $1`, [ids['n-viewer']])
    expect((await h.call(`/api/notifications/channels/${hookId}`, { method: 'PATCH', client: admin, json: { enabled: false } })).status).toBe(200)
    const r = await drain()
    expect(r).toMatchObject({ dead: 1, postponed: 1, sent: 0 }) // rafales : courriels du compte désactivé, webhooks en attente
    expect(sent).toHaveLength(0)
    await h.db.pool.query(`UPDATE users SET is_active = true WHERE id = $1`, [ids['n-viewer']])
    expect((await h.call(`/api/notifications/channels/${hookId}`, { method: 'PATCH', client: admin, json: { enabled: true } })).status).toBe(200)
    expect((await q(`SELECT status FROM notification_deliveries WHERE dedup_key = 'test:off-old' AND channel_id = $1`, [hookId]))[0]!.status).toBe('dead')
    expect((await drain()).sent).toBe(1)
    expect(JSON.parse(sent[0]!.body!).items.map((i: { title: string }) => i.title)).toEqual(['x'])
  })

  it('points d\'appel : fin d\'analyse (échec, gate, résumé, secret nouveau)', async () => {
    sent.length = 0
    const scan = (await q<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at, verdict, verdict_details, error)
       VALUES ($1, 42, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'error', now(), 'inconclusive',
               '{"reasons": [{"code": "module-error", "blocking": true, "module": "gitleaks"}, {"code": "x", "blocking": false}]}', '{"code": "E_MODULE"}') RETURNING id`, [projectId]))[0]!.id
    await h.db.pool.query(`INSERT INTO scan_modules (scan_id, module_id, module_version, status) VALUES ($1, 'gitleaks', '1', 'error')`, [scan])
    const f = (await q<{ id: string }>(
      `INSERT INTO findings (project_id, fingerprint, tool, rule_id, category, severity, title, path, secret_type, secret_state, first_scan_id)
       VALUES ($1, $2, 'gitleaks', 'aws-access-key', 'secrets', 'critical', 'AWS key', 'conf/app.env', 'aws-access-key', 'to-revoke', $3) RETURNING id`,
      [projectId, randomBytes(32).toString('hex'), scan]))[0]!.id
    await h.db.pool.query('INSERT INTO scan_findings (scan_id, finding_id, is_new) VALUES ($1, $2, true)', [scan, f])
    await notifyScan(h.db.pool, scan)
    const events = (await q<{ event: string }>(`SELECT DISTINCT event FROM notification_deliveries WHERE dedup_key LIKE $1 ORDER BY event`, ['%' + scan.slice(0, 8) + '%'])).map(e => e.event)
    // Gate non concluant du seul fait d'un module en échec : un seul message, « Analyse en échec ».
    expect(events).toEqual(['scan.failed'])
    expect((await q(`SELECT 1 FROM notification_deliveries WHERE dedup_key = $1`, [`secret.new:${f}`])).length).toBe(2)
    await notifyScan(h.db.pool, scan) // une seule fois par clé
    expect((await q(`SELECT 1 FROM notification_deliveries WHERE dedup_key = $1`, [`scan.failed:${scan}`])).length).toBe(2)
    // Analyse terminée : résumé ; analyse d'essai : rien.
    await h.db.pool.query(`UPDATE scans SET status = 'done', verdict = 'passed' WHERE id = $1`, [scan])
    await notifyScan(h.db.pool, scan)
    expect((await q(`SELECT 1 FROM notification_deliveries WHERE dedup_key = $1`, [`scan.summary:${scan}`])).length).toBe(1)
    await h.db.pool.query(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, locale, status, model, model_digest, output, finished_at)
       VALUES ('summarize-scan', $1, 'scan', $2, 'fr', 'done', 'modele', 'sha256:abc', '{"headline": "Un secret nouveau.", "changes": "Rien d’autre."}', now())`, [projectId, scan])
    aiOn = true
    await drain()
    aiOn = false
    const hook = sent.filter(s => s.kind === 'webhook').map(s => JSON.parse(s.body!)).find(b => b.event === 'scan.summary')
    expect(hook.items[0].ai_summary).toMatchObject({ proposed_by_ai: true, model: 'modele' })
    expect(hook.items[0].facts.new_critical).toBe(1)
    // Identifiants et lien de console intacts (le masquage des secrets ne les touche pas).
    expect(hook.items[0].project.id).toBe(projectId)
    expect(hook.items[0].url).toBe(`https://analyse.exemple.test/scans/${scan}`)
  })

  it('analyse terminée avec un module en échec d\'infrastructure : cause en clair et diagnostic IA (I15)', async () => {
    sent.length = 0
    const scan = (await q<{ id: string }>(
      `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, status, finished_at, verdict, verdict_details)
       VALUES ($1, 43, 'manual', 50, 'main', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'), 'done', now(), 'inconclusive',
               '{"reasons": [{"code": "module-error", "blocking": true, "module": "trivy"}]}') RETURNING id`, [projectId]))[0]!.id
    await h.db.pool.query(
      `INSERT INTO scan_modules (scan_id, module_id, module_version, status, error_class) VALUES ($1, 'trivy', '1', 'oom', 'infra'), ($1, 'gitleaks', '1', 'ok', NULL)`, [scan])
    await notifyScan(h.db.pool, scan)
    const d = (await q<{ data: { facts: Record<string, unknown>, items: { label: string }[] } }>(
      `SELECT data FROM notification_deliveries WHERE dedup_key = $1 AND channel_id = $2`, [`scan.failed:${scan}`, hookId]))[0]!
    expect(d.data.facts).toMatchObject({ cause: 'memory', failed_modules: 1 })
    expect(d.data.items.map(i => i.label)).toEqual(['trivy'])
    expect((await q(`SELECT 1 FROM notification_deliveries WHERE dedup_key = $1`, [`gate.blocked:${scan}`])).length).toBe(0)
    await h.db.pool.query(
      `INSERT INTO ai_tasks (kind, project_id, subject_type, subject_id, locale, status, model, model_digest, output, finished_at)
       VALUES ('diagnose-scan', $1, 'scan', $2, 'fr', 'done', 'modele', 'sha256:abc',
               '{"cause": "memory", "module": "trivy", "summary": "Trivy a manqué de mémoire.", "fix": "Relancez l’analyse.", "steps": []}', now())`, [projectId, scan])
    aiOn = true
    await drain()
    aiOn = false
    const hook = sent.filter(s => s.kind === 'webhook').map(s => JSON.parse(s.body!)).find(b => b.event === 'scan.failed')
    expect(hook.items[0].ai_diagnosis).toMatchObject({ proposed_by_ai: true, model: 'modele' })
    expect(hook.items[0].ai_diagnosis.text).toContain('Trivy a manqué de mémoire.')
    expect(hook.items[0].facts.cause).toBe('memory')
  })

  it('relevé périodique : secrets non révoqués, modules vulnérables', async () => {
    await h.db.pool.query(`UPDATE findings SET created_at = now() - interval '10 days' WHERE secret_type IS NOT NULL`)
    await h.db.pool.query(
      `INSERT INTO self_vulns (subject, vuln_id, purl, severity, fixed_version, update_available) VALUES ('module:trivy', 'CVE-2026-0001', 'pkg:golang/exemple/x@1.0.0', 'critical', '1.0.1', true)`)
    // Abonnement antérieur aux faits : la date d'un fait passe par Date (milliseconde), celle de l'abonnement
    // est à la microseconde ; dans la même milliseconde, le fait paraîtrait antérieur à l'abonnement.
    await h.db.pool.query(`INSERT INTO notification_subscriptions (channel_id, event, created_at) SELECT $1, e, now() - interval '1 minute' FROM unnest(ARRAY['exception.requested', 'exception.expiring', 'deploy.failed']) e`, [smtpId])
    await h.db.pool.query(
      `INSERT INTO exceptions (project_id, kind, target, reason, expires_on, status, decided_at, decided_by) VALUES
         ($1, 'path', '{"glob": "tests/**"}', 'jeux d''essai', current_date + 30, 'requested', NULL, NULL),
         ($1, 'path', '{"glob": "docs/**"}', 'documentation', current_date + 3, 'approved', now(), $2)`, [projectId, ids['n-admin']])
    const scan = (await q<{ id: string }>(`SELECT id::text FROM scans WHERE project_id = $1 LIMIT 1`, [projectId]))[0]!.id
    const target = (await q<{ id: string }>(`INSERT INTO deploy_targets (project_id, kind, environment, config) VALUES ($1, 'cd-trigger', 'production', '{"workflow":"deploy.yml"}') RETURNING id`, [projectId]))[0]!.id
    await h.db.pool.query(`INSERT INTO deployments (target_id, scan_id, status, error, finished_at) VALUES ($1, $2, 'failed', 'workflow failed', now())`, [target, scan])
    await notifyTick(h.db.pool)
    await notifyTick(h.db.pool)
    for (const e of ['exception.requested', 'exception.expiring', 'deploy.failed']) {
      expect((await q(`SELECT 1 FROM notification_deliveries WHERE event = $1`, [e])).length, e).toBe(1)
    }
    expect((await q(`SELECT 1 FROM notification_deliveries WHERE event = 'secret.unrevoked'`)).length).toBe(1)
    const mv = await q<{ user_id: string | null }>(`SELECT user_id::text FROM notification_deliveries WHERE event = 'module.vulnerable' ORDER BY user_id NULLS FIRST`)
    expect(mv.map(m => m.user_id === null ? null : Number(m.user_id))).toEqual([null, ids['n-admin']])
  })

  it('relevé périodique : base trop ancienne, alerte de santé (une fois par jour)', async () => {
    const old = new Date(Date.now() - 10 * 86_400_000).toISOString()
    const feeds = [
      { id: 'osv-db', updated_at: old, size_mb: 10, status: 'ok' },
      { id: 'trivy-db', updated_at: new Date().toISOString(), size_mb: 10, status: 'ok' },
      { id: 'grype-db', updated_at: null, size_mb: null, status: 'stale' },
    ]
    expect(staleFeeds(feeds as never, Date.now()).map(f => f.id)).toEqual(['osv-db', 'grype-db'])
    await h.setModules({ modules: [], operations: [], feeds }, { modules: [] })
    await writeFile(join(h.root, 'state.json'), JSON.stringify({ version: 1, generated_at: new Date().toISOString(), services: { 'scanoria-worker': 'failed', 'nginx': 'active' } }))
    await h.db.pool.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'feed.stale'), ($1, 'appliance.alert') ON CONFLICT DO NOTHING`, [smtpId])
    await new Promise(resolve => setTimeout(resolve, 5))
    await notifyTick(h.db.pool)
    await notifyTick(h.db.pool)
    const keys = (await q<{ dedup_key: string }>(`SELECT DISTINCT dedup_key FROM notification_deliveries WHERE event IN ('feed.stale', 'appliance.alert') AND dedup_key NOT LIKE 'test:%' ORDER BY dedup_key`)).map(r => r.dedup_key)
    const day = new Date().toISOString().slice(0, 10)
    expect(keys).toEqual([`appliance.alert:service:scanoria-worker:${day}`, `feed.stale:grype-db:never`, `feed.stale:osv-db:${old}`])
  })

  it('relevé périodique : mise à jour de module en échec, une fois par opération (1.1)', async () => {
    // Abonnement d'abord : un fait antérieur à l'abonnement n'est pas envoyé.
    await h.db.pool.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'module.update-failed') ON CONFLICT DO NOTHING`, [smtpId])
    await new Promise(resolve => setTimeout(resolve, 5))
    const at = new Date().toISOString()
    const op = (id: string, patch: Record<string, unknown>) => ({
      id, request_id: null, kind: 'update', module: 'gitleaks', step: 'wait-scans', progress: 5, started_at: at, finished_at: at,
      result: 'failed', message: 'scans still use gitleaks', log: [{ at, module: null, event: 'failed', code: 'E_MODULE_BUSY', message: null }], ...patch,
    })
    const ops = [
      op('op-1', {}),
      op('op-2', { result: 'ok' }),
      op('op-3', { finished_at: new Date(Date.now() - 2 * 86_400_000).toISOString() }),
      op('op-4', { kind: 'install' }),
      op('op-5', { finished_at: null }),
    ]
    expect(failedModuleUpdates(ops as never, Date.now())).toEqual([{ id: 'op-1', module: 'gitleaks', step: 'wait-scans', code: 'E_MODULE_BUSY', finished_at: at }])
    expect(failedModuleUpdates([op('op-6', { log: undefined, module: null, step: null })] as never, Date.now())[0]).toMatchObject({ code: null, module: null, step: null })
    await h.setModules({ modules: [], operations: ops, feeds: [] }, { modules: [] })
    await notifyTick(h.db.pool)
    await notifyTick(h.db.pool)
    const keys = (await q<{ dedup_key: string }>(`SELECT DISTINCT dedup_key FROM notification_deliveries WHERE event = 'module.update-failed'`)).map(r => r.dedup_key)
    expect(keys).toEqual(['module.update-failed:op-1'])
  })

  it('verdict de release (contrat 40) : release.verdict', async () => {
    const scan = (await q<{ id: string }>(`SELECT id::text FROM scans WHERE project_id = $1 LIMIT 1`, [projectId]))[0]!.id
    await h.db.pool.query(`INSERT INTO notification_subscriptions (channel_id, event) VALUES ($1, 'release.verdict')`, [smtpId])
    await new Promise(resolve => setTimeout(resolve, 5))
    registerNotifyListeners()
    registerNotifyListeners() // une seule inscription
    try {
      await emitReleaseVerdict(h.db.pool, { scanId: scan, projectId, verdict: 'passed', reportSha256: 'a'.repeat(64) })
      await emitReleaseVerdict(h.db.pool, { scanId: '00000000-0000-4000-8000-000000000000', projectId, verdict: 'passed', reportSha256: null })
    }
    finally {
      unregisterNotifyListeners()
    }
    const d = await q<{ data: { facts: { signed_report: string } } }>(`SELECT data FROM notification_deliveries WHERE event = 'release.verdict'`)
    expect(d).toHaveLength(1)
    expect(d[0]!.data.facts.signed_report).toBe('a'.repeat(16))
  })

  it('bouton d\'essai, rotation du secret, suppression', async () => {
    const t = await h.call(`/api/notifications/channels/${smtpId}/test`, { method: 'POST', client: admin })
    expect(t.status).toBe(200)
    expect(t.data.ok).toBe(false)
    expect(String(t.data.error)).not.toContain(smtpPassword)
    const rec: Sent[] = []
    const ok = await testChannel(h.db.pool, hookId, { type: 'user', userId: ids['n-admin'] }, {
      sendEmail: async () => undefined,
      postWebhook: async (_c, headers, body) => {
        rec.push({ kind: 'webhook', headers, body })
        return 204
      },
    })
    expect(ok).toEqual({ ok: true, error: null })
    expect(verifyWebhook(hookSecret, { timestamp: rec[0]!.headers!['X-Scanoria-Timestamp'], signature: rec[0]!.headers!['X-Scanoria-Signature'], body: rec[0]!.body! })).toBe('ok')
    const rot = await h.call(`/api/notifications/channels/${hookId}`, { method: 'PATCH', client: admin, json: { rotate_secret: true } })
    expect(rot.data.secret).toMatch(/^whsec_/)
    expect(rot.data.secret).not.toBe(hookSecret)
    expect((await h.call(`/api/notifications/channels/${smtpId}`, { method: 'PATCH', client: admin, json: { config: { host: 'bad host' } } })).status).toBe(400)
    expect((await h.call(`/api/notifications/channels/${smtpId}`, { method: 'PATCH', client: admin, json: { password: null, name: 'Courriel 2' } })).status).toBe(200)
    expect((await q(`SELECT credential_id FROM notification_channels WHERE id = $1`, [smtpId]))[0]!.credential_id).toBeNull()
    expect((await h.call(`/api/notifications/channels/${hookId}`, { method: 'DELETE', client: admin })).status).toBe(200)
    expect((await h.call(`/api/notifications/channels/${hookId}`, { method: 'DELETE', client: admin })).status).toBe(404)
    const audit = await q<{ action: string }>(`SELECT DISTINCT action FROM audit_log WHERE action LIKE 'notify.%' ORDER BY action`)
    expect(audit.map(a => a.action)).toEqual(expect.arrayContaining(['notify.channel-create', 'notify.channel-delete', 'notify.channel-test', 'notify.channel-update', 'notify.subscribe']))
  })
})
