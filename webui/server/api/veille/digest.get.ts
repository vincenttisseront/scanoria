// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/veille/digest (viewer) : dernier résumé de veille hebdomadaire
// (1.3.6, W18) : faits de la semaine calculés sans IA et, s'il est prêt, le
// résumé rédigé par l'IA dans la langue de l'utilisateur (marqué IA, modèle
// et empreinte). Sans connecteur, la réponse est celle d'une appliance sans
// IA (summary null). { digest: null } tant qu'aucune semaine n'est passée.
// Lecture seule.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { connectorEnabled } from '../../ai/enqueue'
import { latestDigest } from '../../veille/digest'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const digest = await latestDigest(getPool(), auth.user.locale)
  if (digest && !(await connectorEnabled())) {
    digest.summary = null
    digest.summary_pending = false
  }
  return { digest }
})
