// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : canaux natifs Mattermost, Microsoft Teams et Matrix, et
// canal syslog, rendus par le notifier (contrat 43).
// - La configuration d'un canal ne contient jamais de secret : l'adresse
//   d'un webhook entrant Mattermost ou Teams (sa clé est dans son chemin) et
//   le jeton Matrix sont des credentials chiffrés (« webhook-secret »,
//   « matrix-token ») ; seuls l'hôte et l'identifiant du salon sont visibles.
// - Le texte vient de renderBlocks (render.ts) : une ligne par fait, URL
//   inertes hors console et références connues, mentions neutralisées. Le
//   Markdown (Mattermost, Teams) est en plus échappé : aucun lien ni image
//   n'est construit à partir d'une donnée ; seul le lien vers la console est
//   un lien. Matrix : HTML entièrement échappé et « m.mentions » vide (aucune
//   mention, même par le nom affiché).
// - Syslog : une trame RFC 5424 par événement (syslog-format.ts).

import { z } from 'zod'
import { getConfig } from '../utils/config'
import { readPublishedState, stateSection } from '../utils/appliance'
import { escapeHtml, type NotifyData, type NotifyEvent, type RenderContext } from './render'
import { FACILITIES, SD_ID, SEVERITIES, formatSyslog, MAX_STREAM_BYTES, MAX_UDP_BYTES, octetFrame, type Facility, type Severity } from './syslog-format'
import { checkHttpsUrl, sendHttps, sendSyslogFrames, type OutboundPolicy, type SyslogResult } from './outbound'
import { escapeMarkdown, matrixPayload, mattermostPayload, syslogFrames, teamsPayload } from './native-render'

export { EVENT_SEVERITY, escapeMarkdown, matrixPayload, mattermostPayload, neutralizeCardText, syslogFrames, teamsPayload } from './native-render'

const PEM_RE = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*(-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)*$/
const HOST_RE = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$|^\d{1,3}(?:\.\d{1,3}){3}$|^\[?[0-9A-Fa-f:.]{2,45}\]?$/
const caPem = z.string().max(16_000).regex(PEM_RE).nullable().default(null)
const locale = z.enum(['fr', 'en']).default('fr')
export const HTTPS_URL_RE = /^https:\/\/[^\s/?#@]+(\/[^\s#]*)?$/
export const httpsUrl = z.string().trim().max(1000).regex(HTTPS_URL_RE)

/** Mattermost : webhook entrant (adresse secrète, à part). */
export const MattermostConfig = z.strictObject({
  /** Hôte du webhook, affiché seulement (l'adresse complète est chiffrée). */
  host: z.string().regex(HOST_RE).nullable().default(null),
  /** Canal de destination, si le webhook autorise à le changer. */
  channel: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/).nullable().default(null),
  ca_pem: caPem,
  locale,
})
export type MattermostConfig = z.infer<typeof MattermostConfig>

/** Teams : webhook (Workflows ou connecteur), carte adaptative ou texte. */
export const TeamsConfig = z.strictObject({
  host: z.string().regex(HOST_RE).nullable().default(null),
  format: z.enum(['adaptive-card', 'text']).default('adaptive-card'),
  ca_pem: caPem,
  locale,
})
export type TeamsConfig = z.infer<typeof TeamsConfig>

/** Matrix : serveur d'accueil, salon (« !id:serveur ») ; jeton chiffré à part. */
export const MatrixConfig = z.strictObject({
  homeserver: z.string().trim().max(300).regex(/^https:\/\/[^\s/?#@]+$/),
  room_id: z.string().regex(/^![A-Za-z0-9._=/+-]{1,200}:[A-Za-z0-9.:[\]-]{1,255}$/),
  ca_pem: caPem,
  locale,
})
export type MatrixConfig = z.infer<typeof MatrixConfig>

const facility = z.enum(Object.keys(FACILITIES) as [Facility, ...Facility[]])
const severity = z.enum(Object.keys(SEVERITIES) as [Severity, ...Severity[]])

/** Syslog RFC 5424 : TLS par défaut ; UDP et TCP en clair seulement avec consentement explicite. */
export const SyslogConfig = z.strictObject({
  host: z.string().regex(HOST_RE),
  port: z.int().min(1).max(65535).nullable().default(null),
  transport: z.enum(['tls', 'tcp', 'udp']).default('tls'),
  allow_insecure: z.boolean().default(false),
  facility: facility.default('local0'),
  /** Gravité imposée ; null : selon l'événement (défaut sûr). */
  severity: severity.nullable().default(null),
  /** Flux du journal d'audit, en plus des alertes abonnées. */
  audit: z.boolean().default(false),
  ca_pem: caPem,
  locale,
}).refine(c => c.transport === 'tls' || c.allow_insecure, { message: 'plaintext syslog needs allow_insecure', path: ['allow_insecure'] })
  .refine(c => c.transport === 'tls' || !c.ca_pem, { message: 'a CA only applies to TLS', path: ['ca_pem'] })
export type SyslogConfig = z.infer<typeof SyslogConfig>

export function syslogPort(c: SyslogConfig): number {
  return c.port ?? (c.transport === 'tls' ? 6514 : 514)
}

export const NATIVE_KINDS = ['mattermost', 'teams', 'matrix', 'syslog'] as const
export type NativeKind = (typeof NATIVE_KINDS)[number]
export type ChannelKind = 'smtp' | 'webhook' | NativeKind

export function isNativeKind(k: string): k is NativeKind {
  return (NATIVE_KINDS as readonly string[]).includes(k)
}

export function parseNativeConfig(kind: NativeKind, cfg: unknown) {
  return kind === 'mattermost'
    ? MattermostConfig.safeParse(cfg)
    : kind === 'teams' ? TeamsConfig.safeParse(cfg) : kind === 'matrix' ? MatrixConfig.safeParse(cfg) : SyslogConfig.safeParse(cfg)
}

/** Politique par défaut : nom de l'appliance lu dans l'état publié. */
export async function appliancePolicy(): Promise<OutboundPolicy> {
  const pub = await readPublishedState(getConfig().stateFile).catch(() => null)
  const fqdn = stateSection<{ fqdn?: string | null }>(pub?.state ?? null, 'appliance')?.fqdn ?? null
  return { fqdn: typeof fqdn === 'string' ? fqdn : null }
}

// ---- envoi ----------------------------------------------------------------------------

export interface NativeTransports {
  sendHttps: typeof sendHttps
  sendSyslogFrames: typeof sendSyslogFrames
}
export const defaultNativeTransports: NativeTransports = { sendHttps, sendSyslogFrames }

export interface NativeSend {
  kind: NativeKind
  config: unknown
  /** URL du webhook (Mattermost, Teams) ou jeton (Matrix) déchiffrés. */
  secret: string | null
  event: NotifyEvent
  group: NotifyData[]
  ctx: RenderContext
  deliveryId: string
  hostname: string | null
  policy: OutboundPolicy
  now: Date
}

function matrixUrl(cfg: MatrixConfig, txn: string): string {
  return `${cfg.homeserver}/_matrix/client/v3/rooms/${encodeURIComponent(cfg.room_id)}/send/m.room.message/${encodeURIComponent(txn)}`
}

/** Envoi d'un groupe par un canal natif ; lève TransportError en cas d'échec. */
export async function sendNative(s: NativeSend, t: NativeTransports = defaultNativeTransports): Promise<void> {
  if (s.kind === 'syslog') {
    const cfg = SyslogConfig.parse(s.config)
    const frames = syslogFrames(s.event, s.group, { ...s.ctx, deliveryId: s.deliveryId, hostname: s.hostname, now: s.now }, cfg).map(f => Buffer.from(f, 'utf8'))
    const r: SyslogResult = await t.sendSyslogFrames({ host: cfg.host, port: syslogPort(cfg), transport: cfg.transport, ca_pem: cfg.ca_pem }, frames, s.policy, octetFrame)
    if (r.error) throw r.error
    return
  }
  if (!s.secret) throw new Error('channel secret missing')
  if (s.kind === 'matrix') {
    const cfg = MatrixConfig.parse(s.config)
    // L'identifiant de transaction est celui de l'envoi : une relance n'ajoute pas de second message.
    await t.sendHttps({ url: matrixUrl(cfg, `scanoria-${s.deliveryId}`), method: 'PUT', headers: { authorization: `Bearer ${s.secret}` }, body: JSON.stringify(matrixPayload(s.event, s.group, s.ctx)), ca_pem: cfg.ca_pem }, s.policy)
    return
  }
  if (s.kind === 'mattermost') {
    const cfg = MattermostConfig.parse(s.config)
    await t.sendHttps({ url: s.secret, method: 'POST', headers: {}, body: JSON.stringify(mattermostPayload(s.event, s.group, s.ctx, cfg)), ca_pem: cfg.ca_pem }, s.policy)
    return
  }
  const cfg = TeamsConfig.parse(s.config)
  await t.sendHttps({ url: s.secret, method: 'POST', headers: {}, body: JSON.stringify(teamsPayload(s.event, s.group, s.ctx, cfg)), ca_pem: cfg.ca_pem }, s.policy)
}

/** Hôte affichable d'une URL de webhook (validée), pour la configuration visible. */
export function webhookHost(url: string, policy: OutboundPolicy): string {
  return checkHttpsUrl(url, policy).hostname
}

/** Contrôle de l'adresse d'un canal natif à l'enregistrement : rend un code d'erreur ou null. */
export function nativeAddressRefusal(kind: NativeKind, cfg: unknown, secret: string | null, policy: OutboundPolicy): string | null {
  try {
    if (kind === 'syslog') {
      const c = SyslogConfig.parse(cfg)
      checkHttpsUrl(`https://${c.host.includes(':') && !c.host.startsWith('[') ? `[${c.host}]` : c.host}/`, policy)
    }
    else if (kind === 'matrix') {
      checkHttpsUrl(MatrixConfig.parse(cfg).homeserver, policy)
    }
    else if (secret) {
      checkHttpsUrl(secret, policy)
    }
    return null
  }
  catch (err) {
    return (err as { code?: string }).code ?? 'E_NOTIFY_ADDRESS'
  }
}

/** Message d'essai d'un canal natif (bouton « envoyer un test ») : aucun contenu d'analyse. */
export async function sendNativeTest(s: Omit<NativeSend, 'event' | 'group' | 'ctx'> & { locale: 'fr' | 'en' }, t: NativeTransports = defaultNativeTransports): Promise<void> {
  const fr = s.locale === 'fr'
  const subject = fr ? 'Scanoria · Message d\'essai' : 'Scanoria · Test message'
  const body = fr ? 'Ce canal de notification fonctionne. Aucune action n\'est attendue.' : 'This notification channel works. No action is required.'
  if (s.kind === 'syslog') {
    const cfg = SyslogConfig.parse(s.config)
    const frame = formatSyslog({ facility: cfg.facility, severity: cfg.severity ?? 'info', timestamp: s.now, hostname: s.hostname, procId: process.pid, msgId: 'notification.test', sd: [{ id: SD_ID, params: { event: 'notification.test', delivery: s.deliveryId } }], msg: `${subject} : ${body}` }, cfg.transport === 'udp' ? MAX_UDP_BYTES : MAX_STREAM_BYTES)
    const r = await t.sendSyslogFrames({ host: cfg.host, port: syslogPort(cfg), transport: cfg.transport, ca_pem: cfg.ca_pem }, [Buffer.from(frame, 'utf8')], s.policy, octetFrame)
    if (r.error) throw r.error
    return
  }
  if (!s.secret) throw new Error('channel secret missing')
  if (s.kind === 'matrix') {
    const cfg = MatrixConfig.parse(s.config)
    const payload = { 'msgtype': 'm.notice', 'body': `${subject}\n${body}`, 'format': 'org.matrix.custom.html', 'formatted_body': `<p><strong>${escapeHtml(subject)}</strong></p><p>${escapeHtml(body)}</p>`, 'm.mentions': {} }
    await t.sendHttps({ url: matrixUrl(cfg, `scanoria-test-${s.deliveryId}`), method: 'PUT', headers: { authorization: `Bearer ${s.secret}` }, body: JSON.stringify(payload), ca_pem: cfg.ca_pem }, s.policy)
    return
  }
  if (s.kind === 'mattermost') {
    const cfg = MattermostConfig.parse(s.config)
    await t.sendHttps({ url: s.secret, method: 'POST', headers: {}, body: JSON.stringify({ username: 'Scanoria', text: `**${escapeMarkdown(subject)}**\n${escapeMarkdown(body)}`, ...(cfg.channel ? { channel: cfg.channel } : {}) }), ca_pem: cfg.ca_pem }, s.policy)
    return
  }
  const cfg = TeamsConfig.parse(s.config)
  const payload = cfg.format === 'text'
    ? { text: `${subject}\n${body}` }
    : { type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: { type: 'AdaptiveCard', version: '1.4', body: [{ type: 'TextBlock', text: subject, weight: 'Bolder', wrap: true }, { type: 'TextBlock', text: body, wrap: true }] } }] }
  await t.sendHttps({ url: s.secret, method: 'POST', headers: {}, body: JSON.stringify(payload), ca_pem: cfg.ca_pem }, s.policy)
}
