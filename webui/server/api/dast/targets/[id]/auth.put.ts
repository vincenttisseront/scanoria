// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// PUT /api/dast/targets/:id/auth {auth: {header, value} | null} (admin
// humain) : remplace ou efface l'authentification de la cible. La valeur est
// chiffrée aussitôt et n'est jamais rendue.

import { defineEventHandler, getRouterParam } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { setDastTargetAuth, targetAuthSchema } from '../../../../dast/targets'
import { dastActor, mapDastError } from '../../../../dast/http'

const body = z.strictObject({ auth: targetAuthSchema.nullable() })

export default defineEventHandler(async (event) => {
  const actor = dastActor(event)
  const { auth } = await readValidated(event, body)
  try {
    return { target: await setDastTargetAuth(getPool(), getRouterParam(event, 'id') ?? '', auth, actor) }
  }
  catch (err) {
    mapDastError(err)
  }
})
