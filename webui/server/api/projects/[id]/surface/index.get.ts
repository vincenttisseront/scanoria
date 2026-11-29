// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/projects/:id/surface (viewer) : surface d'attaque du projet (I22),
// cartographie statique du dernier commit analysé, propositions de l'IA si le
// connecteur est actif, et cibles DAST déjà déclarées. Lecture seule.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { requireRole } from '../../../../utils/http'
import { requireProject } from '../../../../projects/guards'
import { surfaceView } from '../../../../surface/view'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const pool = getPool()
  const project = await requireProject(pool, getRouterParam(event, 'id'))
  const locale = auth.user.locale === 'en' ? 'en' : 'fr'
  return await surfaceView(pool, project.id, locale)
})
