// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/system/defectdojo (admin) : état de l'export vers DefectDojo
// (module, jeton présent, jamais sa valeur) et derniers exports.

import { defineEventHandler } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { dojoStatus } from '../../../dojo/export'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  return await dojoStatus(getPool())
})
