// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : traduction des erreurs du service des notifications en réponses de
// l'API (codes existants, raison précise dans « reason »), et auteur des
// lignes d'audit.

import type { H3Event } from 'h3'
import { apiError, clientAddress, type AuthContext } from '../utils/http'
import { NotifyError } from './channels'

export function actorOf(event: H3Event, auth: AuthContext) {
  return { type: 'user' as const, userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) }
}

export function mapNotifyError(err: unknown): never {
  if (err instanceof NotifyError) {
    if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
    if (err.status === 409) throw apiError(409, 'E_EXISTS', { reason: err.code })
    if (err.status === 403) throw apiError(403, 'E_FORBIDDEN', { reason: err.code })
    if (err.code === 'E_VALIDATION') throw apiError(400, 'E_VALIDATION')
    throw apiError(409, 'E_PRECONDITION', { reason: err.code })
  }
  throw err
}
