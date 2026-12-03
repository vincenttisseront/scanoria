// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : envoi d'un message rendu, par SMTP (nodemailer) ou par webhook HTTPS.
// - SMTP : STARTTLS exigé ou TLS implicite, TLS 1.2 au moins, certificat
//   vérifié (AC du canal en plus des AC du système) ; en clair seulement si
//   l'administrateur l'a coché explicitement (réseau de confiance) ;
// - webhook : HTTPS seulement, certificat vérifié, aucune redirection suivie,
//   délai borné ; un code 2xx vaut réussite.
// Les secrets (mot de passe SMTP, secret HMAC) sont déchiffrés juste avant
// l'envoi et ne sont jamais journalisés ni renvoyés dans une erreur.

import { request } from 'node:https'
import { createTransport } from 'nodemailer'
import type { RenderedEmail } from './render'
import type { SmtpConfig, WebhookConfig } from './config'

export const SEND_TIMEOUT_MS = 15_000

export class TransportError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message)
  }
}

/** Message d'erreur sûr : une ligne, bornée, sans le secret. */
export function safeError(err: unknown, secret?: string | null): string {
  let msg = err instanceof Error ? err.message : String(err)
  if (secret) msg = msg.split(secret).join('***')
  // eslint-disable-next-line no-control-regex
  return msg.replace(/[\u0000-\u001F\u007F]+/g, ' ').slice(0, 500)
}

export async function sendEmail(cfg: SmtpConfig, password: string | null, to: string[], mail: RenderedEmail): Promise<void> {
  const plain = cfg.security === 'none'
  if (plain && !cfg.allow_insecure) throw new TransportError('E_SMTP_INSECURE', 'plaintext SMTP refused without explicit consent')
  const transport = createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.security === 'tls',
    requireTLS: cfg.security === 'starttls',
    ignoreTLS: plain,
    auth: !plain && cfg.username && password ? { user: cfg.username, pass: password } : undefined,
    connectionTimeout: SEND_TIMEOUT_MS,
    greetingTimeout: SEND_TIMEOUT_MS,
    socketTimeout: SEND_TIMEOUT_MS,
    disableFileAccess: true,
    disableUrlAccess: true,
    tls: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      ...(cfg.ca_pem ? { ca: [cfg.ca_pem] } : {}),
    },
  })
  try {
    await transport.sendMail({
      from: cfg.from,
      to,
      subject: mail.subject,
      text: mail.text,
      html: mail.html,
      ...(mail.attachments?.length ? { attachments: mail.attachments.map(a => ({ filename: a.filename, content: a.content, contentType: a.contentType })) } : {}),
      disableFileAccess: true,
      disableUrlAccess: true,
      headers: { 'Auto-Submitted': 'auto-generated', 'X-Auto-Response-Suppress': 'All' },
    })
  }
  catch (err) {
    throw new TransportError('E_SMTP_SEND', safeError(err, password))
  }
  finally {
    transport.close()
  }
}

export async function postWebhook(cfg: WebhookConfig, headers: Record<string, string>, body: string): Promise<number> {
  const url = new URL(cfg.url)
  if (url.protocol !== 'https:' || url.username || url.password) throw new TransportError('E_WEBHOOK_URL', 'webhook URL must be HTTPS without credentials')
  return await new Promise<number>((resolve, reject) => {
    const req = request(url, {
      method: 'POST',
      headers: { ...headers, 'Content-Length': String(Buffer.byteLength(body, 'utf8')) },
      timeout: SEND_TIMEOUT_MS,
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      ...(cfg.ca_pem ? { ca: [cfg.ca_pem] } : {}),
    }, (res) => {
      let seen = 0
      const code = res.statusCode ?? 0
      const settle = () => {
        if (code >= 200 && code < 300) resolve(code)
        else reject(new TransportError('E_WEBHOOK_STATUS', `receiver answered HTTP ${code}`))
      }
      res.on('data', (chunk: Buffer) => {
        seen += chunk.length
        if (seen > 64 * 1024) res.destroy()
      })
      // Corps lu ou abandonné : le code de réponse décide (une promesse ne se règle qu'une fois).
      res.on('end', settle)
      res.on('close', settle)
      res.on('error', settle)
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', err => reject(new TransportError('E_WEBHOOK_SEND', safeError(err))))
    req.end(body)
  })
}
