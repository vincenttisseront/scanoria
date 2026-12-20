// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : configuration des canaux et corps des requêtes de l'API (zod). La
// configuration d'un canal ne contient jamais de secret : le mot de passe
// SMTP et le secret HMAC sont chiffrés à part (credentials, contrat 2).

import { z } from 'zod'
import { NOTIFY_EVENTS } from './render'
import { MatrixConfig, MattermostConfig, SyslogConfig, TeamsConfig, httpsUrl } from './native'

const HOST_RE = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$|^\d{1,3}(?:\.\d{1,3}){3}$|^\[[0-9A-Fa-f:.]{2,45}\]$/
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/
const PEM_RE = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*(-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)*$/

export const email = z.string().max(254).regex(EMAIL_RE)
const caPem = z.string().max(16_000).regex(PEM_RE).nullable().default(null)
const locale = z.enum(['fr', 'en']).default('fr')

export const SmtpConfig = z.strictObject({
  host: z.string().regex(HOST_RE),
  port: z.int().min(1).max(65535).default(587),
  /** starttls (défaut) ou tls (implicite) ; none seulement avec allow_insecure. */
  security: z.enum(['starttls', 'tls', 'none']).default('starttls'),
  allow_insecure: z.boolean().default(false),
  from: email,
  /** Destinataires fixes des abonnements d'administration (sans utilisateur). */
  to: z.array(email).max(20).default([]),
  username: z.string().min(1).max(200).regex(/^[^\r\n]+$/).nullable().default(null),
  ca_pem: caPem,
  locale,
}).refine(c => c.security !== 'none' || c.allow_insecure, { message: 'plaintext SMTP needs allow_insecure', path: ['allow_insecure'] })
  // Jamais de mot de passe en clair sur le réseau : pas d'authentification sans TLS.
  .refine(c => c.security !== 'none' || !c.username, { message: 'plaintext SMTP cannot authenticate', path: ['username'] })
export type SmtpConfig = z.infer<typeof SmtpConfig>

export const WebhookConfig = z.strictObject({
  url: z.string().max(500).regex(/^https:\/\/[^\s/?#@]+(\/[^\s#]*)?$/),
  ca_pem: caPem,
  locale,
})
export type WebhookConfig = z.infer<typeof WebhookConfig>

const name = z.string().trim().min(1).max(100)
export const ChannelCreate = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('smtp'), name, config: SmtpConfig, password: z.string().min(1).max(1000).nullable().default(null) }),
  z.strictObject({ kind: z.literal('webhook'), name, config: WebhookConfig }),
  // 1.0 (J10) : l'adresse d'un webhook entrant et le jeton Matrix sont chiffrés à part.
  z.strictObject({ kind: z.literal('mattermost'), name, config: MattermostConfig, url: httpsUrl }),
  z.strictObject({ kind: z.literal('teams'), name, config: TeamsConfig, url: httpsUrl }),
  z.strictObject({ kind: z.literal('matrix'), name, config: MatrixConfig, token: z.string().min(8).max(2000).regex(/^[\x21-\x7E]+$/) }),
  z.strictObject({ kind: z.literal('syslog'), name, config: SyslogConfig }),
])
export type ChannelCreate = z.infer<typeof ChannelCreate>

export const ChannelPatch = z.strictObject({
  name: name.optional(),
  enabled: z.boolean().optional(),
  /** Configuration complète du même type (remplace l'ancienne). */
  config: z.record(z.string(), z.unknown()).optional(),
  /** SMTP : nouveau mot de passe ; null le retire. */
  password: z.string().min(1).max(1000).nullable().optional(),
  /** Webhook : nouveau secret HMAC généré par l'appliance (montré une fois). */
  rotate_secret: z.literal(true).optional(),
  /** Mattermost, Teams (1.0) : nouvelle adresse du webhook entrant. */
  url: httpsUrl.optional(),
  /** Matrix (1.0) : nouveau jeton d'accès. */
  token: z.string().min(8).max(2000).regex(/^[\x21-\x7E]+$/).optional(),
})

const event = z.enum(NOTIFY_EVENTS)
const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)

/** Abonnement d'administration (canal, événement, projet facultatif, utilisateur facultatif). */
export const SubscriptionCreate = z.strictObject({
  channel_id: uuid,
  events: z.array(event).min(1).max(NOTIFY_EVENTS.length),
  project_id: uuid.nullable().default(null),
  user_id: z.int().positive().nullable().default(null),
  /** W17 : « mine » (abonnement personnel) : seulement ce qui touche les fichiers ou composants suivis de la personne. */
  scope: z.enum(['all', 'mine']).default('all'),
})

/** Abonnement personnel : canal SMTP, courriel de l'utilisateur, projets qu'il voit. */
export const MySubscriptionCreate = z.strictObject({
  events: z.array(event).min(1).max(NOTIFY_EVENTS.length),
  project_id: uuid.nullable().default(null),
  channel_id: uuid.optional(),
  scope: z.enum(['all', 'mine']).default('all'),
})

export const DeliveriesQuery = z.strictObject({
  channel_id: uuid.optional(),
  status: z.enum(['pending', 'sent', 'failed', 'dead']).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
})
