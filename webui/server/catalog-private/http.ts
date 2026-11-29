// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides des routes /api/catalog/private (0.10, F15) : rôle administrateur,
// acteur et demandeur du helper, traduction des erreurs.

import type { H3Event } from 'h3'
import { z } from 'zod'
import { apiError, clientAddress, mapRequestError, requireRole } from '../utils/http'
import { getConfig } from '../utils/config'
import { PrivateCatalogError, type PrivateCatalogContext } from './service'
import { PRIVATE_NAME_RE } from './view'

export function privateCatalogContext(event: H3Event): PrivateCatalogContext {
  const auth = requireRole(event, 'admin')
  const ip = clientAddress(event)
  return {
    cfg: getConfig(),
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip },
    requester: { userId: auth.user.id, username: auth.user.username, address: ip },
  }
}

export function mapPrivateCatalogError(err: unknown): never {
  if (err instanceof PrivateCatalogError) throw apiError(err.status, err.code, err.extra)
  mapRequestError(err)
}

/** Adresse de l'index : HTTPS seul, sans identifiants, requête ni fragment (même motif que le helper). */
export const INDEX_URL_RE = /^https:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(\/[A-Za-z0-9._~%+/-]{0,400})?$/
const indexUrl = z.string().trim().max(500).regex(INDEX_URL_RE).refine(u => !u.split('/').includes('..'), { message: 'dot-segment' })

export const addSchema = z.strictObject({
  name: z.string().trim().regex(PRIVATE_NAME_RE),
  public_key: z.string().trim().min(40).max(2000),
  fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  index_url: indexUrl.nullable().optional(),
})

export const updateSchema = z.strictObject({
  enabled: z.boolean().optional(),
  index_url: indexUrl.nullable().optional(),
  public_key: z.string().trim().min(40).max(2000).optional(),
  fingerprint: z.string().regex(/^[0-9a-f]{64}$/).optional(),
}).refine(b => Object.keys(b).length > 0, { message: 'empty' })
