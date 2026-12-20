// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.0 (M8) : interrupteur global du point MCP et journal des appels.
// Le point MCP est actif par défaut (principe 8) : sans jeton, il ne sert rien.
// Le journal ne garde aucun contenu (outil, projet, durée, taille) et ne
// conserve que 30 jours.

import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import type { CallRecord } from './protocol'

export const SETTINGS_KEY = 'mcp.settings'
export const CALLS_RETENTION_DAYS = 30

export interface McpSettings {
  enabled: boolean
  /**
   * 1.4.4 (M7) : adresse du connecteur dans un tunnel MCP de Claude Enterprise
   * (https://<route>.<domaine du tunnel>/mcp), acceptée comme seconde audience
   * des jetons OAuth ; null sans tunnel.
   */
  tunnel_url: string | null
}

/** Adresse de tunnel admise : HTTPS, nom DNS, chemin /mcp, ni port, ni requête, ni identifiant. */
export const TUNNEL_URL_RE = /^https:\/\/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\/mcp$/

export async function getMcpSettings(db: Queryable): Promise<McpSettings> {
  const { rows } = await db.query<{ value: { enabled?: unknown, tunnel_url?: unknown } }>('SELECT value FROM appliance_settings WHERE key = $1', [SETTINGS_KEY])
  const t = rows[0]?.value?.tunnel_url
  return { enabled: rows[0]?.value?.enabled !== false, tunnel_url: typeof t === 'string' && TUNNEL_URL_RE.test(t) ? t : null }
}

export async function setMcpSettings(db: Queryable, s: McpSettings, actor: AuditActor): Promise<void> {
  await db.query(
    `INSERT INTO appliance_settings (key, value, updated_at, updated_by) VALUES ($1, $2, now(), $3)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
    [SETTINGS_KEY, JSON.stringify(s), actor.userId ?? null])
  await writeAudit(db, { actor, action: 'mcp.settings', outcome: 'success', targetType: 'mcp', targetId: 'settings', details: { ...s } })
}

let lastPurge = 0

export async function recordCall(db: Queryable, c: CallRecord & { tokenId: string, userId: number, durationMs: number }): Promise<void> {
  await db.query(
    `INSERT INTO mcp_calls (token_id, user_id, method, tool, project_id, outcome, error_code, duration_ms, response_bytes)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [c.tokenId, c.userId, c.method, c.tool, c.projectId, c.outcome, c.errorCode, Math.max(0, Math.round(c.durationMs)), c.bytes],
  )
  if (Date.now() - lastPurge > 3_600_000) {
    lastPurge = Date.now()
    await db.query(`DELETE FROM mcp_calls WHERE at < now() - make_interval(days => $1::int)`, [CALLS_RETENTION_DAYS])
    // Quota d'analyses (1.4.2) : seule la dernière heure compte.
    await db.query(`DELETE FROM mcp_scan_requests WHERE at < now() - interval '1 day'`)
  }
}

export interface McpCallView {
  at: string
  username: string | null
  token_prefix: string | null
  method: string
  tool: string | null
  project_slug: string | null
  outcome: string
  error_code: string | null
  duration_ms: number
  response_bytes: number
}

export async function recentMcpCalls(db: Queryable, opts: { userId?: number, limit?: number } = {}): Promise<McpCallView[]> {
  const params: unknown[] = [Math.min(Math.max(opts.limit ?? 100, 1), 500)]
  if (opts.userId !== undefined) params.push(opts.userId)
  const { rows } = await db.query<McpCallView>(
    `SELECT to_char(c.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS at, u.username, t.prefix AS token_prefix,
            c.method, c.tool, p.slug AS project_slug, c.outcome, c.error_code, c.duration_ms, c.response_bytes
       FROM mcp_calls c
       LEFT JOIN users u ON u.id = c.user_id
       LEFT JOIN mcp_tokens t ON t.id = c.token_id
       LEFT JOIN projects p ON p.id = c.project_id
      WHERE c.at > now() - make_interval(days => ${CALLS_RETENTION_DAYS})
      ${opts.userId !== undefined ? 'AND c.user_id = $2' : ''}
      ORDER BY c.at DESC, c.id DESC LIMIT $1`,
    params,
  )
  return rows
}
