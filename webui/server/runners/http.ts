// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides des routes /api/runners (0.9, chantier D) : acteur, demandeur du
// helper et traduction des erreurs (jamais de jeton dans une réponse).

import type { H3Event } from 'h3'
import { apiError, clientAddress, mapRequestError, requireRole } from '../utils/http'
import { getConfig } from '../utils/config'
import { RunnerError, type RunnerContext } from './registrations'

export function runnerContext(event: H3Event): RunnerContext {
  const auth = requireRole(event, 'admin')
  const ip = clientAddress(event)
  return {
    cfg: getConfig(),
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip },
    requester: { userId: auth.user.id, username: auth.user.username, address: ip },
  }
}

export function mapRunnerError(err: unknown): never {
  if (err instanceof RunnerError) {
    const status = err.code === 'E_NOT_FOUND' ? 404 : err.code === 'E_EXISTS' ? 409 : err.code === 'E_VALIDATION' ? 400 : 409
    throw apiError(status, err.code, err.reason ? { reason: err.reason } : {})
  }
  mapRequestError(err)
}
