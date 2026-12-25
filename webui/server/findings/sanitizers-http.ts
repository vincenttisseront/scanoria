// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Écritures de l'API des fonctions de protection (Q7) : une transaction, erreurs
// traduites, et un refus de droit audité hors de la transaction annulée.

import type { H3Event } from 'h3'
import type pg from 'pg'
import { getPool, withTransaction } from '../utils/db'
import { apiError, clientAddress, type requireRole } from '../utils/http'
import { writeAudit } from '../utils/audit'
import { SanitizerError } from './sanitizers'

const STATUS = { E_NOT_FOUND: 404, E_VALIDATION: 400, E_FORBIDDEN: 403, E_EXISTS: 409 } as const

export async function sanitizerWrite<T>(event: H3Event, auth: ReturnType<typeof requireRole>, action: string, targetId: string | null,
  run: (db: pg.PoolClient, user: { id: number, username: string, role: string, ip: string | undefined }) => Promise<T>): Promise<T> {
  const user = { id: auth.user.id, username: auth.user.username, role: auth.user.role, ip: clientAddress(event) }
  const pool = getPool()
  try {
    return await withTransaction(pool, db => run(db, user))
  }
  catch (err) {
    if (!(err instanceof SanitizerError)) throw err
    if (err.code === 'E_FORBIDDEN') {
      await writeAudit(pool, { actor: { type: 'user', userId: user.id, username: user.username, ip: user.ip ?? null }, action, outcome: 'denied', targetType: 'sanitizer', targetId, details: {} })
    }
    throw apiError(STATUS[err.code], err.code, err.detail ? { issues: [{ path: err.detail, code: 'out_of_range' }] } : undefined)
  }
}
