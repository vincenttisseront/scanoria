// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : aides des routes Système > Identité.

import type { H3Event } from 'h3'
import { clientAddress, requireRole } from '../utils/http'
import type { AdminActor } from './admin'

/** Administrateur connecté, avec son adresse pour l'audit. */
export function requireIdentityAdmin(event: H3Event): AdminActor {
  const auth = requireRole(event, 'admin')
  return { userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) ?? null }
}
