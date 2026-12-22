// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.0 (M2) : jetons MCP personnels « scp_ » + 40 caractères alphanumériques.
// - Rattachés à un utilisateur ; la valeur n'est montrée qu'une fois, la base
//   ne garde que l'empreinte SHA-256 et le préfixe (8 caractères).
// - Expiration obligatoire : 30 jours par défaut, 90 au plus.
// - Portées : « read » (toujours présente), « scan » (lancer une analyse et
//   attendre son verdict) et « exception:request » (demander une exception),
//   ces deux dernières depuis la 1.4.2 et pour un opérateur seulement.
// - Restriction facultative à une liste de projets.
// - Le rôle effectif est celui de l'utilisateur au moment de l'appel, plafonné
//   à « operator » : un jeton MCP n'ouvre jamais un droit d'administration.

import { createHash, randomInt, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import type { Role } from '#shared/schemas'

export const MCP_TOKEN_RE = /^scp_[A-Za-z0-9]{40}$/
/** Jeton d'accès OAuth (1.4.4, server/mcp/oauth.ts). */
export const OAUTH_ACCESS_RE = /^sco_[A-Za-z0-9]{40}$/
/** Portées que la console sait créer dans cette version. */
export const MCP_SCOPES = ['read', 'scan', 'exception:request'] as const
/** Portées d'action : jamais pour un compte « viewer ». */
export const MCP_ACTION_SCOPES: readonly McpScope[] = ['scan', 'exception:request']
export type McpScope = 'read' | 'scan' | 'exception:request'
export const DEFAULT_DAYS = 30
export const MAX_DAYS = 90
/** Jetons actifs (non révoqués, non expirés) par utilisateur. */
export const MAX_ACTIVE_PER_USER = 10
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

export const mcpTokenCreateSchema = z.strictObject({
  name: z.string().trim().min(1).max(100),
  expires_in_days: z.number().int().min(1).max(MAX_DAYS).default(DEFAULT_DAYS),
  scopes: z.array(z.enum(MCP_SCOPES)).min(1).max(MCP_SCOPES.length).default(['read'])
    .refine(s => s.includes('read'), { message: 'read is required' }),
  project_ids: z.array(z.string().uuid()).min(1).max(50).nullable().default(null),
})
export type McpTokenCreate = z.infer<typeof mcpTokenCreateSchema>

export class McpTokenError extends Error {
  constructor(public readonly code: string, public readonly status = 400) {
    super(code)
  }
}

export function generateMcpToken(): string {
  let s = 'scp_'
  for (let i = 0; i < 40; i++) s += ALPHABET[randomInt(ALPHABET.length)]
  return s
}

export function hashMcpToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex')
}

export interface McpTokenView {
  id: string
  user_id: string
  username: string
  name: string
  prefix: string
  scopes: string[]
  project_ids: string[] | null
  created_at: string
  expires_at: string
  last_used_at: string | null
  revoked_at: string | null
  state: 'active' | 'expired' | 'revoked'
  /** 1.4.4 : « personal » (jeton créé dans la console) ou « oauth » (autorisation accordée à un client). */
  kind: 'personal' | 'oauth'
  client_id: string | null
}

const TS = (c: string) => `to_char(${c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
const COLUMNS = `t.id::text, t.user_id::text, u.username, t.name, t.prefix, t.scopes,
  (SELECT array_agg(x::text) FROM unnest(t.project_ids) x) AS project_ids,
  ${TS('t.created_at')} AS created_at, ${TS('t.expires_at')} AS expires_at,
  ${TS('t.last_used_at')} AS last_used_at, ${TS('t.revoked_at')} AS revoked_at,
  CASE WHEN t.revoked_at IS NOT NULL THEN 'revoked' WHEN t.expires_at <= now() THEN 'expired' ELSE 'active' END AS state,
  t.kind, t.client_id`

export async function listMcpTokens(db: Queryable, opts: { userId?: number } = {}): Promise<McpTokenView[]> {
  const res = await db.query<McpTokenView>(
    `SELECT ${COLUMNS} FROM mcp_tokens t JOIN users u ON u.id = t.user_id
      ${opts.userId !== undefined ? 'WHERE t.user_id = $1' : ''}
      ORDER BY (t.revoked_at IS NULL AND t.expires_at > now()) DESC, t.created_at DESC LIMIT 500`,
    opts.userId !== undefined ? [opts.userId] : [],
  )
  return res.rows
}

export async function getMcpToken(db: Queryable, id: string): Promise<McpTokenView | null> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return null
  const res = await db.query<McpTokenView>(`SELECT ${COLUMNS} FROM mcp_tokens t JOIN users u ON u.id = t.user_id WHERE t.id = $1`, [id])
  return res.rows[0] ?? null
}

/**
 * Crée un jeton ; les projets demandés doivent exister et être visibles par MCP.
 * À appeler dans une transaction : le verrou rend le plafond de jetons actifs exact
 * quand deux créations arrivent en même temps.
 */
export async function createMcpToken(db: Queryable, userId: number, p: McpTokenCreate): Promise<{ token: string, view: McpTokenView }> {
  await db.query(`SELECT pg_advisory_xact_lock(hashtext('scanoria.mcp-token:' || $1::text))`, [userId])
  const active = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM mcp_tokens WHERE user_id = $1 AND kind = 'personal' AND revoked_at IS NULL AND expires_at > now()`, [userId])
  if ((active.rows[0]?.n ?? 0) >= MAX_ACTIVE_PER_USER) throw new McpTokenError('E_MCP_TOKEN_LIMIT', 409)
  // Portées d'action réservées aux opérateurs et administrateurs (rôle plafonné à operator).
  if (p.scopes.some(s => MCP_ACTION_SCOPES.includes(s))) {
    const u = await db.query<{ role: Role }>('SELECT role FROM users WHERE id = $1', [userId])
    if (u.rows[0]?.role !== 'operator' && u.rows[0]?.role !== 'admin') throw new McpTokenError('E_MCP_SCOPE', 400)
  }
  let projectIds: string[] | null = null
  if (p.project_ids) {
    projectIds = [...new Set(p.project_ids.map(x => x.toLowerCase()))]
    const ok = await db.query<{ n: number }>(
      'SELECT count(*)::int AS n FROM projects WHERE id = ANY($1::uuid[]) AND archived_at IS NULL AND NOT ai_opt_out', [projectIds])
    if ((ok.rows[0]?.n ?? 0) !== projectIds.length) throw new McpTokenError('E_MCP_PROJECT', 400)
  }
  const token = generateMcpToken()
  const res = await db.query<{ id: string }>(
    `INSERT INTO mcp_tokens (user_id, name, token_hash, prefix, scopes, project_ids, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6::uuid[], now() + make_interval(days => $7::int)) RETURNING id::text`,
    [userId, p.name, hashMcpToken(token), token.slice(0, 8), [...new Set(p.scopes)], projectIds, p.expires_in_days],
  )
  return { token, view: (await getMcpToken(db, res.rows[0]!.id))! }
}

/** Révocation par son propriétaire (userId) ou par un administrateur (userId absent). */
export async function revokeMcpToken(db: Queryable, id: string, by: number, opts: { ownerId?: number } = {}): Promise<boolean> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return false
  const res = await db.query(
    `UPDATE mcp_tokens SET revoked_at = now(), revoked_by = $2
      WHERE id = $1 AND revoked_at IS NULL ${opts.ownerId !== undefined ? 'AND user_id = $3' : ''}`,
    opts.ownerId !== undefined ? [id, by, opts.ownerId] : [id, by],
  )
  return (res.rowCount ?? 0) > 0
}

export interface McpCaller {
  tokenId: string
  prefix: string
  userId: number
  username: string
  /** Rôle de l'utilisateur plafonné à operator. */
  role: Role
  locale: 'fr' | 'en'
  scopes: McpScope[]
  projectIds: string[] | null
}

export type McpTokenCheck = { ok: true, caller: McpCaller } | { ok: false, code: 'E_TOKEN_INVALID' | 'E_TOKEN_REVOKED' | 'E_TOKEN_EXPIRED' | 'E_ACCOUNT_UNUSABLE' }

/**
 * Vérifie un jeton présenté : recherche par empreinte puis comparaison en temps
 * constant. Un compte désactivé, verrouillé ou qui doit changer son mot de
 * passe ne passe pas.
 */
export async function verifyMcpToken(db: Queryable, presented: string): Promise<McpTokenCheck> {
  // 1.4.4 : jeton d'accès OAuth « sco_ » (une heure), rattaché à une autorisation.
  const oauth = OAUTH_ACCESS_RE.test(presented)
  if (!oauth && !MCP_TOKEN_RE.test(presented)) return { ok: false, code: 'E_TOKEN_INVALID' }
  const hash = hashMcpToken(presented)
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const res = await db.query<{
    id: string
    token_hash: string
    prefix: string
    scopes: string[]
    project_ids: string[] | null
    revoked: boolean
    expired: boolean
    user_id: string
    username: string
    role: Role
    locale: 'fr' | 'en'
    usable: boolean
  }>(
    `SELECT t.id::text, ${oauth ? 'o.token_hash' : 't.token_hash'}, t.prefix, t.scopes,
            (SELECT array_agg(x::text) FROM unnest(t.project_ids) x) AS project_ids,
            t.revoked_at IS NOT NULL AS revoked, ${oauth ? '(t.expires_at <= now() OR o.expires_at <= now())' : 't.expires_at <= now()'} AS expired,
            u.id::text AS user_id, u.username, u.role, u.locale,
            (u.is_active AND NOT u.must_change_password AND (u.locked_until IS NULL OR u.locked_until <= now())) AS usable
       FROM ${oauth ? 'mcp_oauth_tokens o JOIN mcp_tokens t ON t.id = o.grant_id AND o.kind = \'access\'' : 'mcp_tokens t'}
       JOIN users u ON u.id = t.user_id
      WHERE ${oauth ? 'o.token_hash' : 't.kind = \'personal\' AND t.token_hash'} = $1`,
    [hash],
  )
  const row = res.rows[0]
  if (!row || !timingSafeEqual(Buffer.from(row.token_hash, 'hex'), Buffer.from(hash, 'hex'))) return { ok: false, code: 'E_TOKEN_INVALID' }
  if (row.revoked) return { ok: false, code: 'E_TOKEN_REVOKED' }
  // Compte désactivé, verrouillé ou dont le mot de passe doit changer.
  if (!row.usable) return { ok: false, code: 'E_ACCOUNT_UNUSABLE' }
  if (row.expired) return { ok: false, code: 'E_TOKEN_EXPIRED' }
  await db.query(
    `UPDATE mcp_tokens SET last_used_at = now()
      WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`,
    [row.id],
  )
  return {
    ok: true,
    caller: {
      tokenId: row.id,
      prefix: row.prefix,
      userId: Number(row.user_id),
      username: row.username,
      role: row.role === 'admin' ? 'operator' : row.role,
      locale: row.locale,
      scopes: row.scopes.filter((s): s is McpScope => s === 'read' || s === 'scan' || s === 'exception:request'),
      projectIds: row.project_ids,
    },
  }
}

/**
 * Appelant d'un jeton désigné par son identifiant (ticket d'envoi, 1.4.15) :
 * mêmes refus qu'à la présentation du jeton (révoqué, échu, compte inutilisable).
 */
export async function callerOfToken(db: Queryable, tokenId: string): Promise<McpCaller | null> {
  const res = await db.query<{ prefix: string, scopes: string[], project_ids: string[] | null, user_id: string, username: string, role: Role, locale: 'fr' | 'en' }>(
    `SELECT t.prefix, t.scopes, (SELECT array_agg(x::text) FROM unnest(t.project_ids) x) AS project_ids,
            u.id::text AS user_id, u.username, u.role, u.locale
       FROM mcp_tokens t JOIN users u ON u.id = t.user_id
      WHERE t.id = $1 AND t.revoked_at IS NULL AND t.expires_at > now()
        AND u.is_active AND NOT u.must_change_password AND (u.locked_until IS NULL OR u.locked_until <= now())`,
    [tokenId],
  )
  const row = res.rows[0]
  if (!row) return null
  return {
    tokenId,
    prefix: row.prefix,
    userId: Number(row.user_id),
    username: row.username,
    role: row.role === 'admin' ? 'operator' : row.role,
    locale: row.locale,
    scopes: row.scopes.filter((s): s is McpScope => s === 'read' || s === 'scan' || s === 'exception:request'),
    projectIds: row.project_ids,
  }
}

/** Libellé d'acteur dans l'audit et les demandes : toujours non humain. */
export function mcpLabel(c: Pick<McpCaller, 'username' | 'prefix'>): string {
  return `mcp:${c.username}:${c.prefix}`
}
