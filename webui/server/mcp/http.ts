// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.0 (M2, M8) : aides communes aux routes des jetons MCP.

import { getRequestHost, type H3Event } from 'h3'
import { z } from 'zod'
import { apiError } from '../utils/http'
import { getConfig } from '../utils/config'
import { readPublishedState } from '../utils/appliance'
import { McpTokenError } from './tokens'

export function mapMcpError(err: unknown): never {
  if (err instanceof McpTokenError) {
    if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
    if (err.status === 400) throw apiError(400, 'E_VALIDATION', { reason: err.code })
    throw apiError(409, 'E_PRECONDITION', { reason: err.code })
  }
  throw err
}

/**
 * Adresse du point MCP telle que le poste de l'utilisateur la joint : le nom
 * de l'appliance publié par le helper, sinon le nom sous lequel la console a
 * été appelée.
 */
export async function mcpEndpoint(event: H3Event): Promise<string> {
  const pub = await readPublishedState(getConfig().stateFile).catch(() => null)
  const fqdn = (pub?.state as { appliance?: { fqdn?: unknown } } | null)?.appliance?.fqdn
  const host = typeof fqdn === 'string' && /^[a-z0-9.-]{1,253}$/i.test(fqdn) ? fqdn : getRequestHost(event, { xForwardedHost: false })
  return `https://${host || 'localhost'}/mcp`
}

export const McpSettingsPatch = z.strictObject({ enabled: z.boolean() })
