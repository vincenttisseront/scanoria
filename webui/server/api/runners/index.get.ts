// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/runners?module=<id> (admin) : enregistrements des runners CI, leur
// état publié par le helper (unité active, adresses épinglées) et la note de
// facturation GitHub (version en vigueur, acceptation). Aucun jeton.

import { defineEventHandler, getQuery } from 'h3'
import { getPool } from '../../utils/db'
import { getConfig } from '../../utils/config'
import { apiError, requireRole } from '../../utils/http'
import { getBillingAck, listRegistrations } from '../../runners/registrations'
import { GITHUB_BILLING_SOURCES, GITHUB_BILLING_VERSION } from '#shared/runners'
import { MODULE_ID_RE } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  requireRole(event, 'admin')
  const q = getQuery(event)
  const moduleId = typeof q.module === 'string' && q.module ? q.module : undefined
  if (moduleId && !MODULE_ID_RE.test(moduleId)) throw apiError(400, 'E_VALIDATION')
  const pool = getPool()
  const [registrations, ack] = await Promise.all([listRegistrations(pool, getConfig(), moduleId), getBillingAck(pool)])
  return {
    registrations,
    github_billing: {
      version: GITHUB_BILLING_VERSION,
      sources: GITHUB_BILLING_SOURCES,
      accepted: !!ack && ack.accepted && ack.version === GITHUB_BILLING_VERSION,
      accepted_version: ack?.version ?? null,
      accepted_by: ack?.by ?? null,
      accepted_at: ack?.at ?? null,
    },
  }
})
