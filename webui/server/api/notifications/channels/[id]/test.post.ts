// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/notifications/channels/:id/test (admin) : message d'essai envoyé
// tout de suite (courriel à l'administrateur, ou webhook signé) ; le résultat
// est rendu et tracé dans l'audit.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../../utils/db'
import { requireRole } from '../../../../utils/http'
import { testChannel } from '../../../../notify/channels'
import { actorOf, mapNotifyError } from '../../../../notify/http'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'admin')
  const pool = getPool()
  const me = (await pool.query<{ email: string | null, locale: 'fr' | 'en' }>(`SELECT email, locale FROM users WHERE id = $1`, [auth.user.id])).rows[0]
  try {
    return await testChannel(pool, getRouterParam(event, 'id') ?? '', { ...actorOf(event, auth), email: me?.email ?? null, locale: me?.locale ?? 'fr' })
  }
  catch (err) {
    mapNotifyError(err)
  }
})
