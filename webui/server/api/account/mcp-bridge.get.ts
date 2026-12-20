// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/account/mcp-bridge (1.4.4, M7) : pont stdio scanoria-mcp installé par
// l'appliance (Node.js, sans dépendance), pour un client MCP qui ne lance qu'un
// programme local (Claude Desktop). Aucun secret dedans.

import { defineEventHandler, setHeader } from 'h3'
import { apiError, requireRole } from '../../utils/http'
import { readSmallFile } from '../../devkit/kit'

export const MCP_BRIDGE_FILE = '/usr/share/scanoria/client/scanoria-mcp'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const body = await readSmallFile(process.env.NUXT_SCANORIA_MCP_BRIDGE || MCP_BRIDGE_FILE, 256 * 1024, '#!/usr/bin/env node')
  if (!body) throw apiError(404, 'E_NOT_FOUND')
  setHeader(event, 'content-type', 'text/javascript; charset=utf-8')
  setHeader(event, 'content-disposition', 'attachment; filename="scanoria-mcp"')
  setHeader(event, 'x-content-type-options', 'nosniff')
  return body
})
