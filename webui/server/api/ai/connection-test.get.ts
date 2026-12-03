// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/ai/connection-test (operator) : dernier test de connexion au
// serveur Ollama, étape par étape, et état vu par la console (service IA qui
// ne prend pas le test, ou resté sur une version antérieure).

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { latestConnectionTest } from '../../ai/console'
import { getConfig } from '../../utils/config'
import { getRunningVersion } from '../../utils/appliance'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  return await latestConnectionTest(getPool(), await getRunningVersion(getConfig().versionFile))
})
