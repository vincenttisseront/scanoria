// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PATCH /api/system/mcp (1.4.0, M8, admin) : active ou coupe le point MCP pour
// tous ; les jetons restent, et refonctionnent quand le point est rallumé.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { readValidated, requireRole } from '../../../utils/http'
import { actorOf } from '../../../notify/http'
import { getMcpSettings, setMcpSettings } from '../../../mcp/settings'
import { McpSettingsPatch } from '../../../mcp/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const body = await readValidated(event, McpSettingsPatch)
  const db = getPool()
  const current = await getMcpSettings(db)
  await setMcpSettings(db, {
    enabled: body.enabled ?? current.enabled,
    tunnel_url: body.tunnel_url === undefined ? current.tunnel_url : body.tunnel_url,
  }, actorOf(event, auth))
  return getMcpSettings(db)
})
