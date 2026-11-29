// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/assistant/docs/:file (viewer) : sections d'une page de la
// documentation embarquée (titre, ancre, texte brut), pour les citations
// de l'assistant (I21). Nom de fichier strict : aucun chemin.

import { defineEventHandler, getRouterParam } from 'h3'
import { apiError, requireRole } from '../../../utils/http'
import { DOC_FILE_RE, docIndex } from '../../../assistant/docs'

export default defineEventHandler((event) => {
  requireRole(event, 'viewer')
  const file = getRouterParam(event, 'file') ?? ''
  if (!DOC_FILE_RE.test(file)) throw apiError(404, 'E_NOT_FOUND')
  const sections = docIndex().sections.filter(s => s.file === file)
  if (!sections.length) throw apiError(404, 'E_NOT_FOUND')
  return { file, sections: sections.map(s => ({ anchor: s.anchor, heading: s.heading, text: s.text })) }
})
