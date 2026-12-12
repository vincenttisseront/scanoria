// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.3 (W16) : erreurs et droits des produits déclarés, pour l'API.

import type { H3Event } from 'h3'
import { apiError, requireRole, type AuthContext } from '../utils/http'
import { ProductError } from './products'

/** Opérateur pour les produits d'un projet, administrateur pour ceux de l'appliance. */
export function requireProductRole(event: H3Event, projectId: string | null): AuthContext {
  return requireRole(event, projectId ? 'operator' : 'admin')
}

export function mapProductError(err: unknown): never {
  if (err instanceof ProductError) {
    if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
    if (err.status === 409) throw apiError(409, 'E_PRECONDITION', { reason: err.code })
    throw apiError(400, 'E_VALIDATION', { reason: err.code })
  }
  throw err
}
