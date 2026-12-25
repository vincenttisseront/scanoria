// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/applications/:id/account (admin humain) : compte de test retiré, mot de passe effacé (1.6.7, T3).

import { defineEventHandler, getRouterParam } from 'h3'
import { dastActor, mapDastError } from '../../../dast/http'
import { removeAccount } from '../../../online/account'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  try {
    await removeAccount(getRouterParam(event, 'id') ?? '', actor)
    return { ok: true }
  }
  catch (err) {
    mapDastError(err)
  }
})
