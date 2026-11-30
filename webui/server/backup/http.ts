// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides des routes /api/backups (1.0, chantier C) : acteur (session admin ;
// backups.ts revérifie que c'est une personne) et traduction des erreurs. Un
// jeton d'API n'atteint aucune de ces routes (api-token.ts).

import type { H3Event } from 'h3'
import { apiError, clientAddress, mapRequestError, requireRole } from '../utils/http'
import { BackupError, type BackupActor } from './backups'

export function backupActor(event: H3Event): BackupActor & { username: string } {
  const auth = requireRole(event, 'admin')
  return { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) ?? null }
}

export function mapBackupError(err: unknown): never {
  if (err instanceof BackupError) {
    const status = err.code === 'E_NOT_FOUND' ? 404 : err.code === 'E_FORBIDDEN' ? 403 : err.code === 'E_VALIDATION' ? 400 : 409
    throw apiError(status, err.code, err.reason ? { reason: err.reason } : {})
  }
  mapRequestError(err)
}
