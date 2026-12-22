// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Réponse commune des deux routes du prompt de correction (1.4.14) : langue de
// la requête ou de l'utilisateur, refus, audit (jamais le texte), pas de cache.

import { setHeader, type H3Event } from 'h3'
import { z } from 'zod'
import { getPool } from '../utils/db'
import { writeAudit } from '../utils/audit'
import { apiError, clientAddress, queryValidated, requireRole } from '../utils/http'
import type { FixPrompt, PromptLocale } from './fix-prompt'

const querySchema = z.strictObject({ locale: z.enum(['fr', 'en']).optional() })

export async function sendFixPrompt(event: H3Event, target: { type: 'finding' | 'scan', id: string }, make: (locale: PromptLocale) => Promise<FixPrompt | 'opt-out' | null>): Promise<FixPrompt> {
  const auth = requireRole(event, 'viewer')
  const q = queryValidated(event, querySchema)
  const res = await make(q.locale ?? (auth.user.locale === 'en' ? 'en' : 'fr'))
  if (!res) throw apiError(404, 'E_NOT_FOUND')
  if (res === 'opt-out') throw apiError(403, 'E_AI_OPT_OUT')
  await writeAudit(getPool(), {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: `${target.type}s.fix-prompt`,
    outcome: 'success',
    targetType: target.type,
    targetId: target.id,
    details: { included: res.included, total: res.total },
  })
  setHeader(event, 'cache-control', 'no-store')
  return res
}
