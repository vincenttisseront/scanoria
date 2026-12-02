// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// b41-live (0.9 chantier A, F10) : la console envoie pour de vrai, avec ses
// transports de production, vers un serveur SMTP de test (STARTTLS exigé,
// authentification, AC jetable) et un récepteur de webhooks HTTPS, tous deux
// en conteneur. Lancé par tests/b41-live.sh, qui vérifie ensuite, de façon
// indépendante, les messages reçus et la signature des webhooks.

import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { startHarness, type Client, type Harness } from '../helpers/console-harness'
import { notify } from '../../server/notify/index'
import { deliverDue, type SenderDeps } from '../../server/notify/sender'
import { DEFAULT_ADMIN_EVENTS } from '../../server/notify/channels'
import { postWebhook, sendEmail } from '../../server/notify/transport'

const SMTP = process.env.SCANORIA_NOTIFY_SMTP ?? ''
const HOOK = process.env.SCANORIA_NOTIFY_HOOK ?? ''
const OUT = process.env.SCANORIA_NOTIFY_OUT ?? ''

describe.skipIf(!SMTP || !HOOK || !OUT)('b41-live : envois réels (SMTP STARTTLS, webhook HTTPS)', () => {
  let h: Harness
  let admin: Client
  let smtpId: string
  let hookId: string
  const ca = readFileSync(process.env.SCANORIA_NOTIFY_CA ?? '/dev/null', 'utf8')
  const creds = JSON.parse(readFileSync(process.env.SCANORIA_NOTIFY_CREDS ?? '/dev/null', 'utf8') || '{}') as { user: string, password: string }
  const [host, port] = SMTP.split(':') as [string, string]
  const deps: SenderDeps = { sendEmail, postWebhook, consoleUrl: async () => 'https://analyse.exemple.test', aiEnabled: async () => false, now: () => Date.now() }
  const status = async (key: string) => (await h.db.pool.query<{ status: string, attempts: number, error: string | null }>(
    `SELECT status, attempts, error FROM notification_deliveries WHERE dedup_key = $1 ORDER BY channel_id`, [key])).rows
  const due = async () => {
    await h.db.pool.query(`UPDATE notification_deliveries SET next_attempt_at = now() WHERE status IN ('pending', 'failed')`)
    return deliverDue(h.db.pool, deps)
  }

  beforeAll(async () => {
    h = await startHarness('notify-live')
    admin = await h.login('live-admin', 'admin')
    await h.db.pool.query(`UPDATE users SET email = 'live-admin@exemple.test' WHERE username = 'live-admin'`)
    await h.db.pool.query(
      `INSERT INTO projects (slug, name, source_kind, profile_id, gate_id)
       VALUES ('portail', 'Portail', 'archive', (SELECT id FROM profiles WHERE slug = 'rapide'), (SELECT id FROM gates WHERE slug = 'defaut'))`)
  }, 60_000)

  afterAll(async () => {
    await h?.close()
  })

  it('SMTP : clair refusé sans la case, mauvaise AC refusée, STARTTLS authentifié accepté', async () => {
    const config = { host, port: Number(port), security: 'starttls', from: 'scanoria@exemple.test', to: ['secu@exemple.test'], username: creds.user, ca_pem: ca, locale: 'fr' }
    const plain = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'smtp', name: 'Clair', config: { ...config, security: 'none' }, password: creds.password } })
    expect(plain.status).toBe(400)
    // Case cochée : le serveur exige STARTTLS, l'envoi en clair échoue.
    const insecure = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'smtp', name: 'Clair consenti', config: { ...config, security: 'none', allow_insecure: true, username: null } } })
    expect(insecure.status).toBe(201)
    const t1 = await h.call(`/api/notifications/channels/${insecure.data.id}/test`, { method: 'POST', client: admin })
    expect(t1.data.ok).toBe(false)
    expect(String(t1.data.error)).not.toContain(creds.password)
    expect((await h.call(`/api/notifications/channels/${insecure.data.id}`, { method: 'DELETE', client: admin })).status).toBe(200)
    const noCa = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'smtp', name: 'Sans AC', config: { ...config, ca_pem: null }, password: creds.password } })
    const t2 = await h.call(`/api/notifications/channels/${noCa.data.id}/test`, { method: 'POST', client: admin })
    expect(t2.data.ok).toBe(false)
    expect((await h.call(`/api/notifications/channels/${noCa.data.id}`, { method: 'DELETE', client: admin })).status).toBe(200)
    const bad = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'smtp', name: 'Mauvais mot de passe', config, password: 'mauvais-mot-de-passe' } })
    expect((await h.call(`/api/notifications/channels/${bad.data.id}/test`, { method: 'POST', client: admin })).data.ok).toBe(false)
    expect((await h.call(`/api/notifications/channels/${bad.data.id}`, { method: 'DELETE', client: admin })).status).toBe(200)
    const ok = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'smtp', name: 'Courriel', config, password: creds.password } })
    expect(ok.status).toBe(201)
    smtpId = ok.data.id
    const t3 = await h.call(`/api/notifications/channels/${smtpId}/test`, { method: 'POST', client: admin })
    expect(t3.data).toEqual({ ok: true, error: null })
  }, 60_000)

  it('webhook HTTPS : test signé accepté, secret remis au script pour vérification', async () => {
    const hook = await h.call('/api/notifications/channels', { method: 'POST', client: admin, json: { kind: 'webhook', name: 'Webhook', config: { url: HOOK, ca_pem: ca, locale: 'en' } } })
    expect(hook.status).toBe(201)
    hookId = hook.data.id
    writeFileSync(join(OUT, 'webhook-secret'), hook.data.secret, { mode: 0o600 })
    const t = await h.call(`/api/notifications/channels/${hookId}/test`, { method: 'POST', client: admin })
    expect(t.data).toEqual({ ok: true, error: null })
    const sub = await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: hookId, events: ['scan.failed', 'appliance.alert'] } })
    expect(sub.data.created).toBe(2)
    const mail = await h.call('/api/notifications/subscriptions', { method: 'POST', client: admin, json: { channel_id: smtpId, events: ['scan.failed'] } })
    expect(mail.data.created).toBe(1)
  })

  it('envoi réel, relance après échec du récepteur, déduplication', async () => {
    const project = (await h.db.pool.query<{ id: string }>(`SELECT id::text FROM projects WHERE slug = 'portail'`)).rows[0]!.id
    const data = { title: 'Analyse 7\r\nBcc: victime@exemple.test', project: { id: project, slug: 'portail', name: 'Portail' }, link: '/scans' }
    // Défauts de l'administrateur sur le canal personnel actuel (les canaux supprimés n'en gardent rien).
    expect((await h.db.pool.query(`SELECT count(*)::int AS n FROM notification_subscriptions WHERE channel_id = $1 AND user_id IS NOT NULL`, [smtpId])).rows[0].n).toBe(DEFAULT_ADMIN_EVENTS.length)
    // L'analyse en échec est un défaut des administrateurs (1.0.10) : retirée ici pour compter les seuls abonnements du test.
    await h.db.pool.query(`DELETE FROM notification_subscriptions WHERE channel_id = $1 AND user_id IS NOT NULL AND event = 'scan.failed'`, [smtpId])
    // Le récepteur répond 500 aux deux premiers envois d'événements : relances.
    expect(await notify(h.db.pool, { event: 'scan.failed', projectId: project, dedupKey: 'live:scan.failed:7', data })).toBe(2)
    expect(await notify(h.db.pool, { event: 'scan.failed', projectId: project, dedupKey: 'live:scan.failed:7', data })).toBe(0)
    const first = await deliverDue(h.db.pool, deps)
    expect(first.sent).toBe(1) // courriel à l'adresse fixe du canal
    expect(first.failed).toBe(1)
    const failed = (await status('live:scan.failed:7')).find(d => d.status === 'failed')!
    expect(failed.error).toMatch(/HTTP 500/)
    expect((await due()).failed).toBe(1)
    expect((await due()).sent).toBe(1)
    const end = await status('live:scan.failed:7')
    expect(end.map(d => d.status)).toEqual(['sent', 'sent'])
    expect(end.find(d => d.attempts === 3)).toBeTruthy()
    expect(await notify(h.db.pool, { event: 'appliance.alert', dedupKey: 'live:appliance.alert:disk', data: { title: 'disque' } })).toBe(2)
    expect((await deliverDue(h.db.pool, deps)).sent).toBe(2)
    expect(await notify(h.db.pool, { event: 'appliance.alert', dedupKey: 'live:appliance.alert:disk', data: { title: 'disque' } })).toBe(0)
    expect((await deliverDue(h.db.pool, deps)).sent).toBe(0)
    const rows = (await h.db.pool.query(`SELECT count(*)::int AS n FROM notification_deliveries WHERE data IS NOT NULL`)).rows[0]
    expect(rows.n).toBe(0)
  }, 60_000)
})
