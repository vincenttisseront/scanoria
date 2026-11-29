// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/assistant/docs (viewer) : pages de la documentation embarquée,
// citées par l'assistant (I21). Lecture seule, hors ligne.

import { defineEventHandler } from 'h3'
import { requireRole } from '../../../utils/http'
import { docIndex } from '../../../assistant/docs'

export default defineEventHandler((event) => {
  requireRole(event, 'viewer')
  const files = [...new Set(docIndex().sections.map(s => s.file))]
  return { items: files.map(file => ({ file })) }
})
