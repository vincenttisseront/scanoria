// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/watches (viewer) : composants et éditeurs que la personne
// suit (1.3.2, W17).

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { listWatches } from '../../../veille/watches'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  return { items: await listWatches(getPool(), auth.user.id) }
})
