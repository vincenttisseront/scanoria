// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/registries (admin) : registres surveillés (H10), sans jeton.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { listRegistries } from '../../registries/service'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  return { registries: await listRegistries(getPool()) }
})
