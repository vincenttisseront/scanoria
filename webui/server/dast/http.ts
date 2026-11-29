// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides des routes /api/dast (0.10, chantier A) : acteur et traduction des
// erreurs. Les écritures exigent une session admin (operator pour lancer une
// analyse passive) ; les fonctions de targets.ts revérifient que la personne
// est humaine. Un jeton d'API n'atteint aucune de ces routes (api-token.ts).

import type { H3Event } from 'h3'
import { apiError, clientAddress, mapRequestError, requireRole } from '../utils/http'
import type { AuditActor } from '../utils/audit'
import type { Role } from '#shared/schemas'
import { DastError } from './targets'

export function dastActor(event: H3Event, role: Role = 'admin'): AuditActor & { userId: number, username: string } {
  const auth = requireRole(event, role)
  return { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) ?? null }
}

export function mapDastError(err: unknown): never {
  if (err instanceof DastError) {
    const status = err.code === 'E_NOT_FOUND' ? 404 : err.code === 'E_FORBIDDEN' ? 403 : err.code === 'E_VALIDATION' ? 400 : 409
    throw apiError(status, err.code, err.reason ? { reason: err.reason } : {})
  }
  mapRequestError(err)
}
