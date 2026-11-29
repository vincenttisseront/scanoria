// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/runners/billing (admin) : l'administrateur déclare avoir lu et
// accepté la note de facturation GitHub en vigueur (version exigée, tracée).

import { defineEventHandler } from 'h3'
import { z } from 'zod'
import { getPool } from '../../utils/db'
import { readValidated } from '../../utils/http'
import { acceptBilling } from '../../runners/registrations'
import { mapRunnerError, runnerContext } from '../../runners/http'

const schema = z.strictObject({ version: z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/), accept: z.literal(true) })

export default defineEventHandler(async (event) => {
  const ctx = runnerContext(event)
  const body = await readValidated(event, schema)
  try {
    return { github_billing: await acceptBilling(getPool(), ctx.actor, body.version) }
  }
  catch (err) {
    mapRunnerError(err)
  }
})
