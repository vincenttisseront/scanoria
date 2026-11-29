// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/assistant/messages/:id/feedback (viewer, auteur seulement) :
// 👍/👎 et correction sur une réponse de l'assistant (I24). Le retour sert à
// mesurer l'accord IA/humain ; il n'est jamais envoyé au modèle.

import { defineEventHandler, getRouterParam } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { apiError, readValidated, requireRole } from '../../../../utils/http'
import { saveFeedback } from '../../../../ai/feedback'

const Body = z.strictObject({
  vote: z.union([z.literal(1), z.literal(-1)]),
  correction: z.string().trim().min(1).max(4000).nullable().optional(),
})

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const id = Number(getRouterParam(event, 'id'))
  const body = await readValidated(event, Body)
  if (!Number.isSafeInteger(id) || id < 1) throw apiError(404, 'E_NOT_FOUND')
  const pool = getPool()
  const { rows } = await pool.query<{ ai_task_id: string }>(
    `SELECT m.ai_task_id FROM ai_messages m JOIN ai_conversations c ON c.id = m.conversation_id
      WHERE m.id = $1 AND c.user_id = $2 AND m.role = 'assistant' AND m.ai_task_id IS NOT NULL`, [id, auth.user.id])
  if (!rows[0] || !(await saveFeedback(pool, { task_id: rows[0].ai_task_id, vote: body.vote, correction: body.correction ?? null }, auth.user.id))) {
    throw apiError(404, 'E_NOT_FOUND')
  }
  return { ok: true }
})
