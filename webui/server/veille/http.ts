// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W17) : erreurs des cibles suivies traduites en réponses de l'API.

import { apiError } from '../utils/http'
import { WatchError } from './watches'

export function mapWatchError(err: unknown): never {
  if (err instanceof WatchError) {
    if (err.status === 404) throw apiError(404, 'E_NOT_FOUND')
    if (err.status === 409) throw apiError(409, 'E_PRECONDITION', { reason: err.code })
    throw apiError(400, 'E_VALIDATION', { reason: err.code })
  }
  throw err
}
