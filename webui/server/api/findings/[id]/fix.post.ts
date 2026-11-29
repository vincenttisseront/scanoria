// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/findings/:id/fix (operator) : demande un correctif IA (I4) pour
// ce résultat, en priorité interactive. Le correctif n'est montré qu'après
// vérification par le scanner ; il devient une PR brouillon, jamais fusionnée.

import { defineEventHandler, getRouterParam, readBody } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../utils/db'
import { writeAudit } from '../../../utils/audit'
import { apiError, clientAddress, requireRole } from '../../../utils/http'
import { uuidParam } from '../../../findings/schemas'
import { FixError, requestFix } from '../../../remediation/fix'

const Body = z.strictObject({ locale: z.enum(['fr', 'en']).optional() })

const STATUS: Record<FixError['code'], number> = {
  E_FIX_NOT_ELIGIBLE: 422, E_FIX_ACTIVE: 409, E_FIX_SOURCE: 422, E_FIX_FORGE: 409, E_FIX_AI_UNAVAILABLE: 409,
}

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = uuidParam(getRouterParam(event, 'id'))
  if (!id) throw apiError(404, 'E_NOT_FOUND')
  const body = Body.safeParse((await readBody(event).catch(() => ({}))) ?? {})
  if (!body.success) throw apiError(400, 'E_VALIDATION')
  const pool = getPool()
  const f = await pool.query<{ project_id: string }>('SELECT project_id::text FROM findings WHERE id = $1', [id])
  if (!f.rows[0]) throw apiError(404, 'E_NOT_FOUND')
  let taskId: string | null = null
  let code: FixError['code'] | null = null
  try {
    taskId = await requestFix(pool, { findingId: id, requestedBy: auth.user.id, interactive: true, locale: body.data.locale })
  }
  catch (e) {
    if (!(e instanceof FixError)) throw e
    code = e.code
  }
  await writeAudit(pool, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'remediation.fix.request', outcome: taskId ? 'success' : 'failure', targetType: 'finding', targetId: id,
    details: { project_id: f.rows[0].project_id, task_id: taskId, error: code },
  })
  if (code) throw apiError(STATUS[code], code)
  return { task_id: taskId }
})
