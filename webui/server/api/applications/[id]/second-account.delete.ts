// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/applications/:id/second-account (admin humain) : second compte retiré, mot de passe effacé (1.6.15, T6).

import { defineEventHandler, getRouterParam } from 'h3'
import { dastActor, mapDastError } from '../../../dast/http'
import { removeSecondAccount } from '../../../online/account'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  try {
    await removeSecondAccount(getRouterParam(event, 'id') ?? '', actor)
    return { ok: true }
  }
  catch (err) {
    mapDastError(err)
  }
})
