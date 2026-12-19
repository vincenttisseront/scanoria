// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/upstream (viewer) : notes de version amont (1.3.5, W10).
// Releases des dépendances directes dont les notes parlent de sécurité
// (détection par mots-clés sans IA), avec les projets qui utilisent une
// version publiée avant elles. La lecture IA éventuelle se lit par
// /api/ai/output (kind upstream-release, subject). Lecture seule.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { UpstreamQuery, upstreamReleases } from '../../veille/upstream'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  return upstreamReleases(getPool(), queryValidated(event, UpstreamQuery))
})
