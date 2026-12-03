// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/ai/connection-test (admin) : « Tester Ollama maintenant ». Le test
// est fait par scanoria-ai (seul autorisé à joindre le serveur), hors de la
// file ; la console lit le résultat par GET /api/ai/connection-test.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { apiError, clientAddress, requireRole } from '../../utils/http'
import { requestConnectionTest } from '../../ai/console'
import { writeAudit } from '../../utils/audit'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const pool = getPool()
  const id = await requestConnectionTest(pool, auth.user.id)
  if (!id) throw apiError(409, 'E_UNAVAILABLE')
  await writeAudit(pool, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'ai.connection.test', outcome: 'success', targetType: 'ai', details: { task: id },
  })
  setResponseStatus(event, 202)
  return { id }
})
