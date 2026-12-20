// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.4 (M6) : métadonnées OAuth publiques du point MCP.
// - /.well-known/oauth-protected-resource[/mcp] (RFC 9728) : la ressource
//   (le point MCP) et son serveur d'autorisation, celui de l'appliance ;
// - /.well-known/oauth-authorization-server (RFC 8414) : points du serveur
//   d'autorisation intégré, PKCE S256, clients publics, CIMD.
// Point MCP désactivé (page « Accès MCP ») : 404. Requête arrivée sous le nom
// du tunnel de Claude Enterprise déclaré : la ressource annoncée est
// l'adresse du connecteur dans le tunnel.

import { defineEventHandler, getRequestURL, setHeader, setResponseStatus } from 'h3'
import { getPool } from '../utils/db'
import { getMcpSettings } from '../mcp/settings'
import { announcedResource, oauthIssuer } from '../mcp/http'
import { authorizationServerMetadata, protectedResourceMetadata } from '../mcp/oauth'

const PRM = new Set(['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'])
const ASM = '/.well-known/oauth-authorization-server'

export default defineEventHandler(async (event) => {
  const path = getRequestURL(event).pathname
  if (!PRM.has(path) && path !== ASM) return
  if (event.method !== 'GET' && event.method !== 'HEAD') {
    setHeader(event, 'allow', 'GET')
    setResponseStatus(event, 405)
    return ''
  }
  setHeader(event, 'content-type', 'application/json')
  setHeader(event, 'cache-control', 'no-store')
  const settings = await getMcpSettings(getPool())
  if (!settings.enabled) {
    setResponseStatus(event, 404)
    return JSON.stringify({ error: 'E_MCP_DISABLED' })
  }
  const issuer = await oauthIssuer(event)
  return JSON.stringify(PRM.has(path) ? protectedResourceMetadata(await announcedResource(event, settings), issuer) : authorizationServerMetadata(issuer))
})
