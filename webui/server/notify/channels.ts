// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : canaux, abonnements et envois, côté console. Un canal ne rend jamais
// son secret : le mot de passe SMTP n'est jamais relu par l'API, le secret
// HMAC d'un webhook est généré par l'appliance et montré UNE fois (création
// ou rotation). Défauts sûrs (principe 8) : dès qu'un canal SMTP existe,
// chaque administrateur qui a une adresse est abonné à appliance.alert,
// finding.malicious, module.vulnerable, feed.stale et report.monthly ; s'il
// retire ces abonnements, ils ne reviennent pas. 1.3.2 (W17) : chaque personne
// qui a une adresse reçoit aussi, sans rien régler, les alertes de veille qui
// touchent ses fichiers (CODEOWNERS) ou les composants qu'elle suit (portée
// « mine ») ; les administrateurs les reçoivent toutes.

import { randomUUID } from 'node:crypto'
import type { Queryable } from '../utils/db'
import { decryptSecret, deleteSecret, encryptSecret, rotateSecret, secretInfo } from '../utils/secrets'
import { writeAudit, type AuditActor } from '../utils/audit'
import { canonicalJson, generateWebhookSecret, webhookHeaders } from './signature'
import { AUDIENCE_EVENTS, renderTestEmail, roleAllows, TEST_EVENT, testWebhookPayload, type NotifyEvent } from './render'
import { SmtpConfig, WebhookConfig, type ChannelCreate } from './config'
import { postWebhook, safeError, sendEmail } from './transport'
import { appliancePolicy, defaultNativeTransports, isNativeKind, nativeAddressRefusal, parseNativeConfig, sendNativeTest, webhookHost, type ChannelKind, type NativeTransports } from './native'
import type { OutboundPolicy } from './outbound'
import { forgetCursor } from './audit-syslog'

/**
 * Abonnements par défaut des administrateurs, par génération : chaque
 * génération a son propre relevé, si bien qu'un événement ajouté plus tard
 * (analyse en échec, 1.0.10) atteint aussi les administrateurs déjà abonnés
 * aux premiers défauts, une seule fois.
 */
export const DEFAULT_GENERATIONS: { setting: string, events: NotifyEvent[] }[] = [
  { setting: 'notify.default_subscribed', events: ['appliance.alert', 'finding.malicious', 'module.vulnerable', 'feed.stale', 'report.monthly'] },
  { setting: 'notify.default_subscribed_v2', events: ['scan.failed'] },
  { setting: 'notify.default_subscribed_v3', events: ['module.update-failed'] },
  { setting: 'notify.default_subscribed_v4', events: ['veille.alert'] },
  // 1.3.6 (W18) : résumé de veille de la semaine.
  { setting: 'notify.default_subscribed_v5', events: ['veille.weekly'] },
  // 1.6.2 (T2) : écart sur une application en ligne.
  { setting: 'notify.default_subscribed_v6', events: ['online.changed'] },
]
export const DEFAULT_ADMIN_EVENTS: NotifyEvent[] = DEFAULT_GENERATIONS.flatMap(g => g.events)

/**
 * W17 : abonnements par défaut de portée « mine », pour toute personne active
 * qui a une adresse (un administrateur déjà abonné à tout n'en reçoit pas).
 */
export const DEFAULT_MINE_GENERATIONS: { setting: string, events: NotifyEvent[] }[] = [
  { setting: 'notify.default_mine_v1', events: ['veille.alert'] },
]

export type SubscriptionScope = 'all' | 'mine'

export class NotifyError extends Error {
  constructor(public readonly code: string, public readonly status = 400) {
    super(code)
  }
}

export interface ChannelView {
  id: string
  kind: ChannelKind
  name: string
  config: Record<string, unknown>
  enabled: boolean
  last_error: string | null
  secret: { hint: string, rotated_at: string | null } | null
  created_at: string
  stats: { pending: number, sent: number, failed: number, dead: number }
}

const TS = (c: string) => `to_char(${c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export async function listChannels(db: Queryable): Promise<ChannelView[]> {
  const { rows } = await db.query<Omit<ChannelView, 'secret' | 'stats'> & { credential_id: string | null, stats: ChannelView['stats'] }>(
    `SELECT c.id::text, c.kind, c.name, c.config, c.enabled, c.last_error, c.credential_id::text, ${TS('c.created_at')} AS created_at,
            json_build_object(
              'pending', count(d.id) FILTER (WHERE d.status = 'pending'), 'sent', count(d.id) FILTER (WHERE d.status = 'sent'),
              'failed', count(d.id) FILTER (WHERE d.status = 'failed'), 'dead', count(d.id) FILTER (WHERE d.status = 'dead')) AS stats
       FROM notification_channels c LEFT JOIN notification_deliveries d ON d.channel_id = c.id
      GROUP BY c.id ORDER BY c.name`)
  const out: ChannelView[] = []
  for (const r of rows) {
    const info = await secretInfo(db, r.credential_id)
    const { credential_id: _c, ...rest } = r
    out.push({ ...rest, secret: info ? { hint: info.hint, rotated_at: info.rotated_at } : null })
  }
  return out
}

export async function getChannel(db: Queryable, id: string): Promise<{ id: string, kind: ChannelKind, name: string, config: unknown, credential_id: string | null, enabled: boolean } | null> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) return null
  const { rows } = await db.query(`SELECT id::text, kind, name, config, credential_id::text, enabled FROM notification_channels WHERE id = $1`, [id])
  return rows[0] ?? null
}

/** Crée un canal ; pour un webhook, rend le secret HMAC une seule fois. */
export async function createChannel(db: Queryable, body: ChannelCreate, actor: AuditActor, policy?: OutboundPolicy): Promise<{ id: string, secret: string | null }> {
  let credentialId: string | null = null
  let shown: string | null = null
  if (isNativeKind(body.kind)) {
    // 1.0 (J10) : adresse validée (HTTPS, ni bouclage ni appliance) avant tout enregistrement.
    const b = body as Extract<ChannelCreate, { kind: 'mattermost' | 'teams' | 'matrix' | 'syslog' }>
    const secret = 'url' in b ? b.url : 'token' in b ? b.token : null
    const pol = policy ?? await appliancePolicy()
    const refusal = nativeAddressRefusal(b.kind, b.config, secret, pol)
    if (refusal) throw new NotifyError(refusal)
    if ('url' in b) {
      ;(b.config as { host: string | null }).host = webhookHost(b.url, pol)
      credentialId = await encryptSecret(db, { kind: 'webhook-secret', value: b.url, createdBy: actor.userId ?? null })
    }
    else if ('token' in b) {
      credentialId = await encryptSecret(db, { kind: 'matrix-token', value: b.token, createdBy: actor.userId ?? null })
    }
  }
  else if (body.kind === 'webhook') {
    shown = generateWebhookSecret()
    credentialId = await encryptSecret(db, { kind: 'webhook-secret', value: shown, createdBy: actor.userId ?? null })
  }
  else if (body.kind === 'smtp' && body.password) {
    credentialId = await encryptSecret(db, { kind: 'smtp-password', value: body.password, username: body.config.username, createdBy: actor.userId ?? null })
  }
  const id = randomUUID()
  try {
    await db.query(
      `INSERT INTO notification_channels (id, kind, name, config, credential_id, created_by) VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, body.kind, body.name, JSON.stringify(body.config), credentialId, actor.userId ?? null])
  }
  catch (err) {
    if (credentialId) await deleteSecret(db, credentialId)
    if ((err as { code?: string }).code === '23505') throw new NotifyError('E_NAME_TAKEN', 409)
    throw err
  }
  await writeAudit(db, { actor, action: 'notify.channel-create', outcome: 'success', targetType: 'notification-channel', targetId: id, details: { kind: body.kind, name: body.name } })
  if (body.kind === 'smtp') await applyDefaultSubscriptions(db)
  return { id, secret: shown }
}

export async function updateChannel(db: Queryable, id: string, patch: { name?: string, enabled?: boolean, config?: Record<string, unknown>, password?: string | null, rotate_secret?: true, url?: string, token?: string }, actor: AuditActor, policy?: OutboundPolicy): Promise<{ secret: string | null }> {
  const ch = await getChannel(db, id)
  if (!ch) throw new NotifyError('E_NOT_FOUND', 404)
  let config: unknown = ch.config
  if (patch.config) {
    const parsed = isNativeKind(ch.kind) ? parseNativeConfig(ch.kind, patch.config) : ch.kind === 'smtp' ? SmtpConfig.safeParse(patch.config) : WebhookConfig.safeParse(patch.config)
    if (!parsed.success) throw new NotifyError('E_VALIDATION')
    config = parsed.data
  }
  let credentialId = ch.credential_id
  let shown: string | null = null
  if (isNativeKind(ch.kind)) {
    if (patch.url !== undefined && ch.kind !== 'mattermost' && ch.kind !== 'teams') throw new NotifyError('E_VALIDATION')
    if (patch.token !== undefined && ch.kind !== 'matrix') throw new NotifyError('E_VALIDATION')
    const pol = policy ?? await appliancePolicy()
    if (patch.config || patch.url) {
      const refusal = nativeAddressRefusal(ch.kind, config, patch.url ?? null, pol)
      if (refusal) throw new NotifyError(refusal)
    }
    if (ch.kind === 'mattermost' || ch.kind === 'teams') {
      if (patch.url) {
        if (credentialId) await rotateSecret(db, credentialId, patch.url)
        else credentialId = await encryptSecret(db, { kind: 'webhook-secret', value: patch.url, createdBy: actor.userId ?? null })
        ;(config as { host: string | null }).host = webhookHost(patch.url, pol)
      }
      else if (patch.config) {
        // L'hôte affiché suit toujours l'adresse chiffrée, jamais la configuration envoyée.
        ;(config as { host: string | null }).host = (ch.config as { host?: string | null }).host ?? null
      }
    }
    if (ch.kind === 'matrix' && patch.token) {
      if (credentialId) await rotateSecret(db, credentialId, patch.token)
      else credentialId = await encryptSecret(db, { kind: 'matrix-token', value: patch.token, createdBy: actor.userId ?? null })
    }
    if (ch.kind === 'syslog' && patch.config && !(config as { audit?: boolean }).audit) await forgetCursor(db, id)
  }
  if (ch.kind === 'webhook' && patch.rotate_secret) {
    shown = generateWebhookSecret()
    if (credentialId) await rotateSecret(db, credentialId, shown)
    else credentialId = await encryptSecret(db, { kind: 'webhook-secret', value: shown, createdBy: actor.userId ?? null })
  }
  if (ch.kind === 'smtp' && patch.password !== undefined) {
    const username = (config as { username?: string | null }).username ?? null
    if (patch.password === null) {
      if (credentialId) await db.query(`UPDATE notification_channels SET credential_id = NULL WHERE id = $1`, [id])
      if (credentialId) await deleteSecret(db, credentialId)
      credentialId = null
    }
    else if (credentialId) await rotateSecret(db, credentialId, patch.password, username)
    else credentialId = await encryptSecret(db, { kind: 'smtp-password', value: patch.password, username, createdBy: actor.userId ?? null })
  }
  try {
    await db.query(
      `UPDATE notification_channels SET name = COALESCE($2, name), enabled = COALESCE($3, enabled), config = $4, credential_id = $5,
              last_error = CASE WHEN $3 IS NOT NULL OR $6 THEN NULL ELSE last_error END
        WHERE id = $1`,
      [id, patch.name ?? null, patch.enabled ?? null, JSON.stringify(config), credentialId, !!patch.config])
  }
  catch (err) {
    if ((err as { code?: string }).code === '23505') throw new NotifyError('E_NAME_TAKEN', 409)
    throw err
  }
  await writeAudit(db, {
    actor, action: 'notify.channel-update', outcome: 'success', targetType: 'notification-channel', targetId: id,
    details: { name: patch.name, enabled: patch.enabled, config_changed: !!patch.config, password_changed: patch.password !== undefined, secret_rotated: !!shown, url_changed: patch.url !== undefined, token_changed: patch.token !== undefined },
  })
  if (ch.kind === 'smtp' && patch.enabled) await applyDefaultSubscriptions(db)
  return { secret: shown }
}

export async function deleteChannel(db: Queryable, id: string, actor: AuditActor): Promise<void> {
  const ch = await getChannel(db, id)
  if (!ch) throw new NotifyError('E_NOT_FOUND', 404)
  await db.query(`DELETE FROM notification_channels WHERE id = $1`, [id])
  if (ch.credential_id) await deleteSecret(db, ch.credential_id)
  if (ch.kind === 'syslog') await forgetCursor(db, id)
  await writeAudit(db, { actor, action: 'notify.channel-delete', outcome: 'success', targetType: 'notification-channel', targetId: id, details: { name: ch.name, kind: ch.kind } })
}

export interface TestTransports { sendEmail: typeof sendEmail, postWebhook: typeof postWebhook, native?: NativeTransports, policy?: OutboundPolicy, hostname?: string | null }
const DEFAULT_TRANSPORTS: TestTransports = { sendEmail, postWebhook }

/** Bouton « envoyer un test » : envoi direct (hors file), résultat rendu à l'administrateur. */
export async function testChannel(db: Queryable, id: string, actor: AuditActor & { email?: string | null, locale?: 'fr' | 'en' }, deps: TestTransports = DEFAULT_TRANSPORTS): Promise<{ ok: boolean, error: string | null }> {
  const ch = await getChannel(db, id)
  if (!ch) throw new NotifyError('E_NOT_FOUND', 404)
  let secret: string | null = null
  let error: string | null = null
  try {
    if (ch.kind === 'smtp') {
      const cfg = SmtpConfig.parse(ch.config)
      const to = actor.email ? [actor.email] : cfg.to
      if (!to.length) throw new NotifyError('E_NO_RECIPIENT')
      secret = ch.credential_id ? (await decryptSecret(db, ch.credential_id)).value : null
      await deps.sendEmail(cfg, secret, to, renderTestEmail(actor.locale ?? cfg.locale))
    }
    else if (isNativeKind(ch.kind)) {
      if (ch.kind !== 'syslog' && !ch.credential_id) throw new NotifyError('E_NO_SECRET')
      secret = ch.credential_id ? (await decryptSecret(db, ch.credential_id)).value : null
      const policy = deps.policy ?? await appliancePolicy()
      await sendNativeTest({
        kind: ch.kind, config: ch.config, secret, deliveryId: randomUUID(), hostname: deps.hostname ?? policy.fqdn, policy, now: new Date(),
        locale: actor.locale ?? ((ch.config as { locale?: 'fr' | 'en' }).locale ?? 'fr'),
      }, deps.native ?? defaultNativeTransports)
    }
    else {
      const cfg = WebhookConfig.parse(ch.config)
      if (!ch.credential_id) throw new NotifyError('E_NO_SECRET')
      secret = (await decryptSecret(db, ch.credential_id)).value
      const timestamp = Math.floor(Date.now() / 1000)
      const deliveryId = randomUUID()
      const body = canonicalJson(testWebhookPayload(cfg.locale, deliveryId, timestamp))
      await deps.postWebhook(cfg, { ...webhookHeaders(secret, { event: TEST_EVENT, deliveryId, timestamp, body }) }, body)
    }
  }
  catch (err) {
    error = err instanceof NotifyError ? err.code : safeError(err, secret)
  }
  await db.query(`UPDATE notification_channels SET last_error = $2 WHERE id = $1`, [id, error])
  await writeAudit(db, { actor, action: 'notify.channel-test', outcome: error ? 'failure' : 'success', targetType: 'notification-channel', targetId: id, details: { error } })
  return { ok: !error, error }
}

// ---- abonnements --------------------------------------------------------------------------

export interface SubscriptionView {
  id: string
  channel_id: string
  channel_name: string
  event: NotifyEvent
  project_id: string | null
  project_name: string | null
  user_id: number | null
  username: string | null
  scope: SubscriptionScope
  created_at: string
}

export async function listSubscriptions(db: Queryable, f: { userId?: number, channelId?: string } = {}): Promise<SubscriptionView[]> {
  const { rows } = await db.query<SubscriptionView>(
    `SELECT s.id::text, s.channel_id::text, c.name AS channel_name, s.event, s.project_id::text, p.name AS project_name,
            s.user_id::int AS user_id, u.username, s.scope, ${TS('s.created_at')} AS created_at
       FROM notification_subscriptions s JOIN notification_channels c ON c.id = s.channel_id
       LEFT JOIN projects p ON p.id = s.project_id LEFT JOIN users u ON u.id = s.user_id
      WHERE ($1::bigint IS NULL OR s.user_id = $1) AND ($2::uuid IS NULL OR s.channel_id = $2)
      ORDER BY c.name, s.event, p.name NULLS FIRST, u.username NULLS FIRST LIMIT 2000`, [f.userId ?? null, f.channelId ?? null])
  return rows
}

/** Ajoute des abonnements (déjà présents : ignorés, ou portée changée) ; rend le nombre créé ou changé. */
export async function addSubscriptions(db: Queryable, args: { channelId: string, events: NotifyEvent[], projectId: string | null, userId: number | null, scope?: SubscriptionScope }, actor: AuditActor): Promise<number> {
  const scope: SubscriptionScope = args.scope ?? 'all'
  const ch = await getChannel(db, args.channelId)
  if (!ch) throw new NotifyError('E_NOT_FOUND', 404)
  if (args.userId !== null && ch.kind !== 'smtp') throw new NotifyError('E_PERSONAL_SMTP_ONLY')
  // « mine » : abonnement personnel seulement (le public d'un événement est une liste de comptes).
  if (scope === 'mine' && args.userId === null) throw new NotifyError('E_SCOPE_PERSONAL_ONLY')
  if (scope === 'mine' && args.events.some(e => !AUDIENCE_EVENTS.has(e))) throw new NotifyError('E_SCOPE_EVENT')
  if (args.projectId) {
    const p = await db.query(`SELECT 1 FROM projects WHERE id = $1`, [args.projectId])
    if (!p.rows.length) throw new NotifyError('E_NOT_FOUND', 404)
  }
  if (args.userId !== null) {
    const u = (await db.query<{ role: string, email: string | null, is_active: boolean }>(`SELECT role, email, is_active FROM users WHERE id = $1`, [args.userId])).rows[0]
    if (!u || !u.is_active) throw new NotifyError('E_NOT_FOUND', 404)
    if (!u.email) throw new NotifyError('E_NO_EMAIL')
    // Un destinataire ne reçoit que ce que son rôle lui permet de voir (contrat 43).
    if (args.events.some(e => !roleAllows(u.role, e))) throw new NotifyError('E_FORBIDDEN_EVENT', 403)
  }
  let n = 0
  for (const event of args.events) {
    const r = await db.query(
      // Déjà abonné avec l'autre portée : la portée demandée remplace l'ancienne (comptée comme créée).
      `INSERT INTO notification_subscriptions (channel_id, event, project_id, user_id, scope) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (channel_id, event, COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid), COALESCE(user_id, 0))
       DO UPDATE SET scope = EXCLUDED.scope WHERE notification_subscriptions.scope <> EXCLUDED.scope`,
      [args.channelId, event, args.projectId, args.userId, scope])
    n += r.rowCount ?? 0
  }
  await writeAudit(db, { actor, action: 'notify.subscribe', outcome: 'success', targetType: 'notification-channel', targetId: args.channelId, details: { events: args.events, project_id: args.projectId, user_id: args.userId, scope, created: n } })
  return n
}

/** Retire un abonnement ; un utilisateur non administrateur ne retire que les siens. */
export async function removeSubscription(db: Queryable, id: string, actor: AuditActor, ownerOnly: number | null): Promise<void> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) throw new NotifyError('E_NOT_FOUND', 404)
  const r = await db.query<{ channel_id: string, event: string, user_id: string | null }>(
    `DELETE FROM notification_subscriptions WHERE id = $1 AND ($2::bigint IS NULL OR user_id = $2) RETURNING channel_id::text, event, user_id::text`, [id, ownerOnly])
  if (!r.rows[0]) throw new NotifyError('E_NOT_FOUND', 404)
  await writeAudit(db, { actor, action: 'notify.unsubscribe', outcome: 'success', targetType: 'notification-subscription', targetId: id, details: { event: r.rows[0].event, user_id: r.rows[0].user_id } })
}

/** Canal des abonnements personnels : le premier canal SMTP actif. */
export async function personalChannel(db: Queryable): Promise<{ id: string, name: string } | null> {
  const { rows } = await db.query<{ id: string, name: string }>(
    `SELECT id::text, name FROM notification_channels WHERE kind = 'smtp' AND enabled ORDER BY created_at, name LIMIT 1`)
  return rows[0] ?? null
}

/**
 * Principe 8 : chaque administrateur actif qui a une adresse est abonné une
 * fois (et une seule) aux événements par défaut sur le canal personnel. Le
 * relevé est tenu par canal : un abonnement retiré n'est jamais remis, mais un
 * nouveau canal personnel (l'ancien supprimé) reçoit à nouveau les défauts.
 */
export async function applyDefaultSubscriptions(db: Queryable): Promise<number> {
  const ch = await personalChannel(db)
  if (!ch) return 0
  let n = 0
  for (const g of DEFAULT_GENERATIONS) n += await applyGeneration(db, ch.id, g.setting, g.events, 'admins')
  // Après les défauts des administrateurs : un administrateur abonné à tout n'a pas d'abonnement « mine ».
  for (const g of DEFAULT_MINE_GENERATIONS) n += await applyGeneration(db, ch.id, g.setting, g.events, 'everyone')
  return n
}

async function applyGeneration(db: Queryable, channelId: string, setting: string, events: NotifyEvent[], who: 'admins' | 'everyone'): Promise<number> {
  const done = (await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = $1`, [setting])).rows[0]?.value
  const already = new Set(Array.isArray(done) ? done.filter((x): x is string => typeof x === 'string') : [])
  const scope: SubscriptionScope = who === 'admins' ? 'all' : 'mine'
  const { rows } = await db.query<{ id: string, role: string }>(
    `SELECT id::text, role FROM users WHERE ($1::boolean IS FALSE OR role = 'admin') AND is_active AND email IS NOT NULL AND kind = 'human' ORDER BY id`,
    [who === 'admins'])
  const fresh = rows.map(r => Number(r.id)).filter(id => !already.has(`${channelId}:${id}`))
  if (!fresh.length) return 0
  const roles = new Map(rows.map(r => [Number(r.id), r.role]))
  let n = 0
  for (const userId of fresh) {
    for (const event of events) {
      if (!roleAllows(roles.get(userId) ?? '', event)) continue
      const r = await db.query(
        `INSERT INTO notification_subscriptions (channel_id, event, project_id, user_id, scope) VALUES ($1, $2, NULL, $3, $4) ON CONFLICT DO NOTHING`,
        [channelId, event, userId, scope])
      n += r.rowCount ?? 0
    }
    already.add(`${channelId}:${userId}`)
  }
  // Canaux supprimés : leurs entrées sont oubliées.
  const live = new Set((await db.query<{ id: string }>(`SELECT id::text FROM notification_channels`)).rows.map(r => r.id))
  const kept = [...already].filter(k => live.has(k.split(':')[0]!)).sort((a, b) => a.localeCompare(b))
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at) VALUES ($1, $2, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [setting, JSON.stringify(kept)])
  if (n) {
    await writeAudit(db, { actor: { type: 'system' }, action: 'notify.default-subscriptions', outcome: 'success', targetType: 'notification-channel', targetId: channelId, details: { users: fresh, events, scope } })
  }
  return n
}

export interface DeliveryView {
  id: string
  channel_id: string
  channel_name: string
  event: string
  dedup_key: string
  project_id: string | null
  username: string | null
  status: string
  attempts: number
  error: string | null
  created_at: string
  next_attempt_at: string
  sent_at: string | null
}

export async function listDeliveries(db: Queryable, q: { channel_id?: string, status?: string, limit: number }): Promise<DeliveryView[]> {
  const { rows } = await db.query<DeliveryView>(
    `SELECT d.id::text, d.channel_id::text, c.name AS channel_name, d.event, d.dedup_key, d.project_id::text, u.username, d.status, d.attempts, d.error,
            ${TS('d.created_at')} AS created_at, ${TS('d.next_attempt_at')} AS next_attempt_at, ${TS('d.sent_at')} AS sent_at
       FROM notification_deliveries d JOIN notification_channels c ON c.id = d.channel_id LEFT JOIN users u ON u.id = d.user_id
      WHERE ($1::uuid IS NULL OR d.channel_id = $1) AND ($2::text IS NULL OR d.status = $2)
      ORDER BY d.created_at DESC LIMIT $3`, [q.channel_id ?? null, q.status ?? null, q.limit])
  return rows
}
