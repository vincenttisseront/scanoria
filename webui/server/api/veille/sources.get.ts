// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/sources (viewer) : âge, seuil et origine de chaque base de
// la veille (1.3.6, W19). Lecture seule.

import { defineEventHandler } from 'h3'
import { requireRole } from '../../utils/http'
import { veilleSources } from '../../veille/sources'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return veilleSources()
})
