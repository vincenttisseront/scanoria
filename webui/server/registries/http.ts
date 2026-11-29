// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides des routes des registres (0.10, chantier B, H10).

import { apiError } from '../utils/http'
import { RegistryError } from './client'
import { RegistryServiceError } from './service'

const STATUS: Record<RegistryServiceError['code'], number> = { E_EXISTS: 409, E_NOT_FOUND: 404, E_VALIDATION: 400 }

/** Erreur du service ou du registre → erreur d'API ; le code du registre seul, jamais son texte. */
export async function registryCall<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn()
  }
  catch (err) {
    if (err instanceof RegistryServiceError) throw apiError(STATUS[err.code], err.code)
    if (err instanceof RegistryError) throw apiError(502, 'E_REGISTRY', { reason: err.code })
    throw err
  }
}
