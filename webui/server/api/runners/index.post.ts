// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/runners (admin) : enregistre un runner CI (§ 8, contrat 48). Un
// refus (dépôt public, facturation GitHub non acceptée, forge injoignable) est
// enregistré avec sa raison et rendu en 200 ; une demande acceptée part au
// helper (202). Le jeton éventuel est chiffré aussitôt et jamais rendu.

import { defineEventHandler, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { readValidated } from '../../utils/http'
import { createRegistration, registrationInputSchema } from '../../runners/registrations'
import { mapRunnerError, runnerContext } from '../../runners/http'

export default defineEventHandler(async (event) => {
  const ctx = runnerContext(event)
  const body = await readValidated(event, registrationInputSchema)
  try {
    const out = await createRegistration(getPool(), body, ctx)
    setResponseStatus(event, out.requestId ? 202 : 200)
    return { registration: out.registration, request_id: out.requestId }
  }
  catch (err) {
    mapRunnerError(err)
  }
})
