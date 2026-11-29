// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/reports/monthly (admin) : produit à nouveau le rapport d'un mois
// (global ou d'un projet). La production se fait en fond ; la page suit l'état.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../../utils/db'
import { apiError, readValidated, requireRole } from '../../../utils/http'
import { writeAudit } from '../../../utils/audit'
import { RegenerateBody } from '../../../reports/api'
import { regenerateReport } from '../../../reports/tick'
import { actorOf } from '../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const b = await readValidated(event, RegenerateBody)
  const pool = getPool()
  if (b.period >= new Date().toISOString().slice(0, 7)) throw apiError(400, 'E_VALIDATION', { reason: 'period-not-finished' })
  // Aucun rapport avant la mise en service de l'appliance (premier compte créé).
  const first = (await pool.query<{ m: string | null }>(`SELECT to_char(date_trunc('month', min(created_at)), 'YYYY-MM-DD') AS m FROM users`)).rows[0]?.m
  if (first && b.period < first) throw apiError(400, 'E_VALIDATION', { reason: 'period-before-install' })
  if (b.project_id && !(await pool.query(`SELECT 1 FROM projects WHERE id = $1`, [b.project_id])).rows.length) throw apiError(404, 'E_NOT_FOUND')
  const id = await regenerateReport(pool, b.period, b.project_id)
  await writeAudit(pool, { actor: actorOf(event, auth), action: 'report.monthly-generate', outcome: 'success', targetType: 'monthly-report', targetId: id, details: { period: b.period, project_id: b.project_id } })
  setResponseStatus(event, 202)
  return { id }
})
