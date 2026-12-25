// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Erreurs de la mise de côté d'une règle (Q9) traduites en réponses de l'API ; un
// refus de droit est audité, hors de la transaction annulée.

import type { Queryable } from '../utils/db'
import { writeAudit } from '../utils/audit'
import { apiError } from '../utils/http'
import { DemotionError } from './rule-reliability'

const STATUS = { E_NOT_FOUND: 404, E_VALIDATION: 400, E_FORBIDDEN: 403, E_EXISTS: 409 } as const

export async function demotionHttpError(err: unknown, db: Queryable, user: { id: number, username: string, ip?: string | null }, action: string, details: Record<string, unknown>): Promise<unknown> {
  if (!(err instanceof DemotionError)) return err
  if (err.code === 'E_FORBIDDEN') {
    await writeAudit(db, { actor: { type: 'user', userId: user.id, username: user.username, ip: user.ip ?? null }, action, outcome: 'denied', targetType: 'rule-demotion', targetId: null, details })
  }
  return apiError(STATUS[err.code], err.code, err.detail ? { issues: [{ path: err.detail, code: 'out_of_range' }] } : undefined)
}
