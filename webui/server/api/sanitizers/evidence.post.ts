// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/sanitizers/evidence (operator) : résultats du projet qui passent par une
// fonction, avant de la déclarer. Rien n'est écrit.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { readValidated, requireRole } from '../../utils/http'
import { sanitizerEvidence, sanitizerTargetSchema } from '../../findings/sanitizers'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  return sanitizerEvidence(getPool(), await readValidated(event, sanitizerTargetSchema))
})
