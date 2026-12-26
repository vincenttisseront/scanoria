// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/applications/:id/version-source {source: {path, key} | null}
// (operator humain) : où l'application annonce sa version (1.6.18, T9).

import { defineEventHandler, getRouterParam } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../utils/db'
import { readValidated } from '../../../utils/http'
import { VERSION_KEY_RE, VERSION_PATH_RE } from '#shared/online-version'
import { dastActor, mapDastError } from '../../../dast/http'
import { setVersionSource } from '../../../online/version'

const body = z.strictObject({
  source: z.strictObject({ path: z.string().regex(VERSION_PATH_RE), key: z.string().max(200).regex(VERSION_KEY_RE).nullable() }).nullable(),
})

export default defineEventHandler(async (event) => {
  const actor = dastActor(event, 'operator')
  const input = await readValidated(event, body)
  try {
    return { source: await setVersionSource(getPool(), getRouterParam(event, 'id') ?? '', input.source, actor) }
  }
  catch (err) {
    mapDastError(err)
  }
})
