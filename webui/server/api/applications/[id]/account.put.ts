// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/applications/:id/account {username, password?, login_path, marker}
// (admin humain) : compte de test (1.6.7, T3). Le mot de passe n'est jamais rendu.

import { defineEventHandler, getRouterParam } from 'h3'
import { readValidated } from '../../../utils/http'
import { dastActor, mapDastError } from '../../../dast/http'
import { setAccount } from '../../../online/account'
import { accountBody } from '../../../online/account-body'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const input = await readValidated(event, accountBody)
  try {
    return { account: await setAccount(getRouterParam(event, 'id') ?? '', input, actor) }
  }
  catch (err) {
    mapDastError(err)
  }
})
