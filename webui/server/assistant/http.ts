// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) : erreurs de l'assistant traduites en erreurs d'API à code stable.

import { getRouterParam, type H3Event } from 'h3'
import { apiError, requireRole } from '../utils/http'
import { AssistantError } from './conversations'

export async function assistantCall<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn()
  }
  catch (err) {
    if (err instanceof AssistantError) throw apiError(err.status, err.code, err.reason ? { reason: err.reason } : {})
    throw err
  }
}

/** Personne connectée (viewer au moins) et identifiant de conversation de la route. */
export function assistantRoute(event: H3Event) {
  const auth = requireRole(event, 'viewer')
  return { user: { id: auth.user.id, role: auth.user.role, locale: auth.user.locale }, id: getRouterParam(event, 'id') ?? '' }
}
