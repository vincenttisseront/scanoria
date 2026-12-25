// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/applications/:id/account {username, password?, login_path, marker}
// (admin humain) : compte de test (1.6.7, T3). Le mot de passe n'est jamais rendu.

import { defineEventHandler, getRouterParam } from 'h3'
import { z } from 'zod'
import { readValidated } from '../../../utils/http'
import { dastActor, mapDastError } from '../../../dast/http'
import { setAccount } from '../../../online/account'

// eslint-disable-next-line no-control-regex
const line = (min: number, max: number) => z.string().min(min).max(max).regex(/^[^\u0000-\u001f\u007f]+$/)
const body = z.strictObject({
  username: line(1, 254),
  // Quatre caractères au moins : en dessous, rien ne pourrait le masquer dans un journal.
  password: line(4, 1024).optional(),
  login_path: z.string().max(512).regex(/^\/(?!\/)[!-~]*$/),
  marker: line(3, 120).refine(v => v.trim().length >= 3),
})

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const input = await readValidated(event, body)
  try {
    return { account: await setAccount(getRouterParam(event, 'id') ?? '', input, actor) }
  }
  catch (err) {
    mapDastError(err)
  }
})
