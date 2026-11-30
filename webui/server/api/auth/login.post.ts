// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/auth/login : compte local, puis (1.0, chantier A) annuaire LDAP
// si aucun compte local ne porte cet identifiant. Limitation par adresse
// (20 / 10 min), verrouillage du compte après N échecs (local ou externe),
// réponse identique pour tout échec ; la raison n'est que dans l'audit.

import { defineEventHandler, setHeader } from 'h3'
import { getPool } from '../../utils/db'
import { apiError, clientAddress, readValidated } from '../../utils/http'
import { getAuthSettings } from '../../utils/settings'
import { authenticate } from '../../utils/users'
import { loginLimiter } from '../../utils/ratelimit'
import { openSession } from '../../auth/session'
import { directoryLogin, traceLogin, type LoginMethod } from '../../auth/login'
import type { ProviderRow } from '../../auth/store'
import { loginSchema } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  const ip = clientAddress(event)
  const limiterKey = ip ?? 'unknown'
  if (!loginLimiter.hit(limiterKey)) {
    setHeader(event, 'retry-after', loginLimiter.retryAfterSeconds(limiterKey))
    throw apiError(429, 'E_RATE_LIMITED')
  }
  const body = await readValidated(event, loginSchema)
  const typed = body.username.trim()
  const username = typed.toLowerCase()
  const pool = getPool()
  const settings = await getAuthSettings(pool)
  const local = await authenticate(pool, username, body.password, settings)
  let method: LoginMethod = 'local'
  let provider: ProviderRow | null = null
  let result: { ok: true, userId: number, username: string, created?: boolean } | { ok: false, userId?: number, reason: string, lockedNow?: boolean, subject?: string } = local
  if (!local.ok && local.reason === 'unknown') {
    const dir = await directoryLogin(pool, typed, body.password, settings)
    if (dir.ok || dir.provider || dir.reason !== 'unknown') {
      method = 'ldap'
      provider = dir.provider
      result = dir
    }
  }
  if (!result.ok) {
    await traceLogin(pool, {
      outcome: 'failure', method, provider, username, userId: result.userId ?? null, reason: result.reason,
      lockedNow: result.lockedNow, subject: result.subject, ip,
    }, settings)
    throw apiError(401, 'E_INVALID_CREDENTIALS')
  }
  const csrf = await openSession(event, result.userId)
  await traceLogin(pool, { outcome: 'success', method, provider, username: result.username, userId: result.userId, created: result.created, ip }, settings)
  return { ok: true, csrf }
})
