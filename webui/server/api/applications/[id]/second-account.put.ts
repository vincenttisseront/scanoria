// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/applications/:id/second-account {username, password?, login_path, marker, rights}
// (admin humain) : second compte de test, pour comparer les droits (1.6.15, T6). Le mot de passe n'est jamais rendu.

import { defineEventHandler, getRouterParam } from 'h3'
import { readValidated } from '../../../utils/http'
import { dastActor, mapDastError } from '../../../dast/http'
import { setSecondAccount } from '../../../online/account'
import { secondAccountBody } from '../../../online/account-body'

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const input = await readValidated(event, secondAccountBody)
  try {
    return { account: await setSecondAccount(getRouterParam(event, 'id') ?? '', input, actor) }
  }
  catch (err) {
    mapDastError(err)
  }
})
