// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10, contrat 43 : corps et signature du webhook générique de Scanoria.
// - corps : JSON canonique (clés triées, sans espaces), le même à chaque relance ;
// - en-têtes : X-Scanoria-Event, X-Scanoria-Delivery, X-Scanoria-Timestamp
//   (secondes Unix) et X-Scanoria-Signature: sha256=<hex>, HMAC-SHA256 de
//   « timestamp + "." + corps » avec le secret du canal ;
// - un récepteur vérifie la signature à temps constant et refuse un
//   horodatage trop ancien ou trop en avance (rejeu), 5 minutes par défaut.
// Aucune dépendance hors de node:crypto : le module est aussi chargé seul par
// tests/b41-notify.sh.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

/** Écart toléré entre l'horodatage signé et l'horloge du récepteur. */
export const WEBHOOK_TOLERANCE_S = 300
const MAX_DEPTH = 20

/** JSON canonique : clés triées (unités de code UTF-16), aucun espace, profondeur bornée. */
export function canonicalJson(value: unknown, depth = 0): string {
  if (depth > MAX_DEPTH) throw new Error('canonical json: too deep')
  if (value === null || value === undefined) return 'null'
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('canonical json: non-finite number')
    return JSON.stringify(Object.is(value, -0) ? 0 : value)
  }
  if (typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(v => canonicalJson(v, depth + 1)).join(',')}]`
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>
    const keys = Object.keys(obj).filter(k => obj[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k], depth + 1)}`).join(',')}}`
  }
  throw new Error(`canonical json: unsupported ${typeof value}`)
}

/** Secret HMAC généré par l'appliance (montré une seule fois) : « whsec_ » + 43 caractères base64url. */
export function generateWebhookSecret(): string {
  return `whsec_${randomBytes(32).toString('base64url')}`
}

/** Valeur de X-Scanoria-Signature pour un horodatage (secondes) et un corps exacts. */
export function signWebhook(secret: string, timestamp: number, body: string): string {
  return `sha256=${createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex')}`
}

export interface SignedHeaders {
  'Content-Type': string
  'User-Agent': string
  'X-Scanoria-Event': string
  'X-Scanoria-Delivery': string
  'X-Scanoria-Timestamp': string
  'X-Scanoria-Signature': string
}

export function webhookHeaders(secret: string, args: { event: string, deliveryId: string, timestamp: number, body: string }): SignedHeaders {
  return {
    'Content-Type': 'application/json',
    'User-Agent': 'Scanoria-Webhook/1',
    'X-Scanoria-Event': args.event,
    'X-Scanoria-Delivery': args.deliveryId,
    'X-Scanoria-Timestamp': String(args.timestamp),
    'X-Scanoria-Signature': signWebhook(secret, args.timestamp, args.body),
  }
}

export type VerifyOutcome = 'ok' | 'missing' | 'bad-timestamp' | 'expired' | 'bad-signature'

/**
 * Vérification côté récepteur (documentée pour les intégrateurs, utilisée par
 * les tests) : signature à temps constant, horodatage dans la tolérance.
 */
export function verifyWebhook(secret: string, args: { timestamp: string | undefined, signature: string | undefined, body: string, now?: number, toleranceS?: number }): VerifyOutcome {
  if (!args.timestamp || !args.signature) return 'missing'
  if (!/^\d{1,12}$/.test(args.timestamp)) return 'bad-timestamp'
  const ts = Number(args.timestamp)
  const now = Math.floor((args.now ?? Date.now()) / 1000)
  if (Math.abs(now - ts) > (args.toleranceS ?? WEBHOOK_TOLERANCE_S)) return 'expired'
  const expected = Buffer.from(signWebhook(secret, ts, args.body))
  const given = Buffer.from(args.signature)
  if (given.length !== expected.length) {
    timingSafeEqual(expected, expected)
    return 'bad-signature'
  }
  return timingSafeEqual(given, expected) ? 'ok' : 'bad-signature'
}
