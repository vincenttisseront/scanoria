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
import { TUNNEL_URL_RE, type McpSettings } from './settings'

export function mapMcpError(err: unknown): never {
  if (err instanceof McpTokenError) {
    if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
    if (err.status === 400) throw apiError(400, 'E_VALIDATION', { reason: err.code })
    throw apiError(409, 'E_PRECONDITION', { reason: err.code })
  }
  throw err
}

/**
 * Nom sous lequel le poste de l'utilisateur joint l'appliance : le nom de
 * l'appliance publié par le helper, sinon le nom sous lequel la console a été
 * appelée.
 */
export async function publicHost(event: H3Event): Promise<string> {
  const pub = await readPublishedState(getConfig().stateFile).catch(() => null)
  const fqdn = (pub?.state as { appliance?: { fqdn?: unknown } } | null)?.appliance?.fqdn
  const host = typeof fqdn === 'string' && /^[a-z0-9.-]{1,253}$/i.test(fqdn) ? fqdn : getRequestHost(event, { xForwardedHost: false })
  return (host || 'localhost').toLowerCase()
}

/** Adresse du point MCP (aussi l'audience des jetons OAuth, RFC 8707). */
export async function mcpEndpoint(event: H3Event): Promise<string> {
  return `https://${await publicHost(event)}/mcp`
}

/** Émetteur du serveur d'autorisation OAuth intégré (1.4.4, M6). */
export async function oauthIssuer(event: H3Event): Promise<string> {
  return `https://${await publicHost(event)}`
}

export const McpSettingsPatch = z.strictObject({
  enabled: z.boolean().optional(),
  tunnel_url: z.string().trim().toLowerCase().max(300).regex(TUNNEL_URL_RE).nullable().optional(),
})

/**
 * Audiences acceptées pour un jeton OAuth : le point MCP de l'appliance, et
 * l'adresse du connecteur dans le tunnel de Claude Enterprise si elle est
 * déclarée.
 */
export async function mcpAudiences(event: H3Event, settings: Pick<McpSettings, 'tunnel_url'>): Promise<string[]> {
  return [await mcpEndpoint(event), ...(settings.tunnel_url ? [settings.tunnel_url] : [])]
}

/**
 * Ressource annoncée par les métadonnées (RFC 9728) : l'adresse du tunnel quand
 * la requête arrive sous son nom, sinon le point MCP de l'appliance.
 */
export async function announcedResource(event: H3Event, settings: Pick<McpSettings, 'tunnel_url'>): Promise<string> {
  if (settings.tunnel_url) {
    const host = getRequestHost(event, { xForwardedHost: false }).toLowerCase()
    if (host && host === new URL(settings.tunnel_url).host) return settings.tunnel_url
  }
  return mcpEndpoint(event)
}
