// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : jetons d'API de portée « metrics » et accès à /metrics.
// - Un jeton « scm_… » n'ouvre que GET /metrics (aucune autre route, aucun
//   projet) : il n'est pas un jeton de la CI. Seule son empreinte SHA-256 est
//   gardée ; la valeur est montrée une seule fois, à la création.
// - Les jetons sont rangés dans appliance_settings (« metrics.tokens ») :
//   ils ne sont rattachés à aucun projet, contrairement à api_tokens.
// - Sans jeton, /metrics n'est servi qu'à une adresse d'un réseau
//   d'administration déclaré (pare-feu de l'appliance), si l'administrateur
//   ne l'a pas désactivé ; jamais à une adresse quelconque, ni quand aucun
//   réseau n'est déclaré.

import { createHash, randomInt, randomUUID, timingSafeEqual } from 'node:crypto'
import { BlockList, isIP } from 'node:net'
import type pg from 'pg'
import { withTransaction, type Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { FixedWindowLimiter } from '../utils/ratelimit'

export const TOKENS_KEY = 'metrics.tokens'
export const SETTINGS_KEY = 'metrics.settings'
export const MAX_TOKENS = 20
const TOKEN_RE = /^scm_[A-Za-z0-9]{40}$/
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
/** last_used_at enregistré au plus une fois par minute et par jeton. */
const TOUCH_EVERY_MS = 60_000

export interface StoredToken {
  id: string
  name: string
  prefix: string
  token_hash: string
  created_by: number | null
  created_at: string
  expires_at: string | null
  last_used_at: string | null
  revoked_at: string | null
}
export type TokenView = Omit<StoredToken, 'token_hash'>

export interface MetricsSettings {
  /** Accès sans jeton depuis un réseau d'administration déclaré (défaut : oui). */
  allow_admin_networks: boolean
}

/** GET /metrics : 30 jetons refusés par adresse et par tranche de 10 minutes. */
export const badMetricsTokenLimiter = new FixedWindowLimiter(30, 10 * 60_000)

export class MetricsError extends Error {
  constructor(public readonly code: string, public readonly status = 400) {
    super(code)
  }
}

function sha256(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex')
}

export function generateToken(): string {
  // randomInt tire sans biais (rejet), contrairement à un modulo sur des octets.
  let s = 'scm_'
  for (let i = 0; i < 40; i++) s += ALPHABET[randomInt(ALPHABET.length)]
  return s
}

function isStored(x: unknown): x is StoredToken {
  const t = x as StoredToken
  return !!t && typeof t === 'object' && typeof t.id === 'string' && typeof t.token_hash === 'string' && /^[0-9a-f]{64}$/.test(t.token_hash)
}

async function readTokens(db: Queryable, lock = false): Promise<StoredToken[]> {
  const { rows } = await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = $1${lock ? ' FOR UPDATE' : ''}`, [TOKENS_KEY])
  const v = rows[0]?.value
  return Array.isArray(v) ? v.filter(isStored) : []
}

async function writeTokens(db: Queryable, tokens: StoredToken[], userId: number | null): Promise<void> {
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at, updated_by) VALUES ($1, $2, now(), $3)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
    [TOKENS_KEY, JSON.stringify(tokens), userId])
}

function view(t: StoredToken): TokenView {
  const { token_hash: _h, ...rest } = t
  return rest
}

export async function listTokens(db: Queryable): Promise<TokenView[]> {
  return (await readTokens(db)).map(view).sort((a, b) => b.created_at.localeCompare(a.created_at))
}

/** Transaction courte : verrou sur la ligne des jetons. */
async function withLock<T>(pool: pg.Pool, fn: (tokens: StoredToken[]) => Promise<{ tokens: StoredToken[], result: T }>, userId: number | null): Promise<T> {
  return await withTransaction(pool, async (client) => {
    await client.query(`INSERT INTO appliance_settings (key, value) VALUES ($1, '[]'::jsonb) ON CONFLICT (key) DO NOTHING`, [TOKENS_KEY])
    const { tokens, result } = await fn(await readTokens(client, true))
    await writeTokens(client, tokens, userId)
    return result
  })
}

/** Crée un jeton ; rend sa valeur UNE seule fois. */
export async function createToken(db: pg.Pool, input: { name: string, expiresInDays: number | null }, actor: AuditActor): Promise<{ token: string, view: TokenView }> {
  const value = generateToken()
  const now = new Date()
  const t: StoredToken = {
    id: randomUUID(),
    name: input.name,
    prefix: value.slice(0, 8),
    token_hash: sha256(value),
    created_by: actor.userId ?? null,
    created_at: now.toISOString(),
    expires_at: input.expiresInDays ? new Date(now.getTime() + input.expiresInDays * 86_400_000).toISOString() : null,
    last_used_at: null,
    revoked_at: null,
  }
  await withLock(db, async (tokens) => {
    if (tokens.filter(x => !x.revoked_at).length >= MAX_TOKENS) throw new MetricsError('E_TOO_MANY_TOKENS', 409)
    // Les jetons révoqués depuis plus de 90 jours sont oubliés.
    const keep = tokens.filter(x => !x.revoked_at || now.getTime() - Date.parse(x.revoked_at) < 90 * 86_400_000)
    return { tokens: [...keep, t], result: null }
  }, actor.userId ?? null)
  await writeAudit(db, { actor, action: 'metrics.token-create', outcome: 'success', targetType: 'metrics-token', targetId: t.id, details: { name: t.name, prefix: t.prefix, expires_at: t.expires_at } })
  return { token: value, view: view(t) }
}

export async function revokeToken(db: pg.Pool, id: string, actor: AuditActor): Promise<void> {
  const name = await withLock(db, async (tokens) => {
    const t = tokens.find(x => x.id === id && !x.revoked_at)
    if (!t) throw new MetricsError('E_NOT_FOUND', 404)
    t.revoked_at = new Date().toISOString()
    return { tokens, result: t.name }
  }, actor.userId ?? null)
  await writeAudit(db, { actor, action: 'metrics.token-revoke', outcome: 'success', targetType: 'metrics-token', targetId: id, details: { name } })
}

export async function getMetricsSettings(db: Queryable): Promise<MetricsSettings> {
  const { rows } = await db.query<{ value: { allow_admin_networks?: unknown } }>(`SELECT value FROM appliance_settings WHERE key = $1`, [SETTINGS_KEY])
  const v = rows[0]?.value
  return { allow_admin_networks: v?.allow_admin_networks !== false }
}

export async function setMetricsSettings(db: Queryable, s: MetricsSettings, actor: AuditActor): Promise<void> {
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at, updated_by) VALUES ($1, $2, now(), $3)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
    [SETTINGS_KEY, JSON.stringify(s), actor.userId ?? null])
  await writeAudit(db, { actor, action: 'metrics.settings', outcome: 'success', targetType: 'metrics', targetId: 'settings', details: { ...s } })
}

const touched = new Map<string, number>()

/** Jeton valide (empreinte comparée en temps constant à chaque jeton actif) : rend son id, ou null. */
export async function verifyToken(db: Queryable, value: string, now = Date.now()): Promise<string | null> {
  if (!TOKEN_RE.test(value)) return null
  const want = Buffer.from(sha256(value), 'hex')
  let found: StoredToken | null = null
  for (const t of await readTokens(db)) {
    const ok = timingSafeEqual(Buffer.from(t.token_hash, 'hex'), want)
    if (ok && !t.revoked_at && (!t.expires_at || Date.parse(t.expires_at) > now)) found = t
  }
  if (!found) return null
  if (now - (touched.get(found.id) ?? 0) > TOUCH_EVERY_MS) {
    touched.set(found.id, now)
    await db.query(
      `UPDATE appliance_settings SET value = (
         SELECT COALESCE(jsonb_agg(CASE WHEN e->>'id' = $2 THEN jsonb_set(e, '{last_used_at}', to_jsonb($3::text)) ELSE e END), '[]'::jsonb)
           FROM jsonb_array_elements(value) e)
        WHERE key = $1`, [TOKENS_KEY, found.id, new Date(now).toISOString()]).catch(() => {})
  }
  return found.id
}

/** Adresse dans l'un des réseaux (CIDR IPv4 ou IPv6) ; une liste vide ne contient rien. */
export function inNetworks(address: string | undefined | null, networks: string[]): boolean {
  if (!address || !networks.length) return false
  let a = address.trim()
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(a)
  if (mapped) a = mapped[1]!
  const family = isIP(a)
  if (!family) return false
  const list = new BlockList()
  for (const n of networks) {
    const m = /^([0-9a-fA-F:.]+)(?:\/(\d{1,3}))?$/.exec(n.trim())
    if (!m) continue
    const f = isIP(m[1]!)
    if (!f) continue
    const max = f === 4 ? 32 : 128
    const prefix = m[2] === undefined ? max : Number(m[2])
    if (prefix > max) continue
    // Un réseau « tout le monde » (0.0.0.0/0, ::/0) n'est pas un réseau d'administration.
    if (prefix === 0) continue
    list.addSubnet(m[1]!, prefix, f === 4 ? 'ipv4' : 'ipv6')
  }
  return list.check(a, family === 4 ? 'ipv4' : 'ipv6')
}
