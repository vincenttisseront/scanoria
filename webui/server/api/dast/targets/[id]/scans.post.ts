// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/dast/targets/:id/scans {project_id?, ref?, mode?} (operator
// humain ; admin pour le mode actif) : analyse DAST de la cible avec le
// profil « dast » → 202 {scan_id, number, url}.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../../utils/db'
import { readValidated } from '../../../../utils/http'
import { launchDastScan } from '../../../../dast/scans'
import { dastActor, mapDastError } from '../../../../dast/http'
import { uuidSchema } from '#shared/schemas'
import { DAST_MODES } from '#shared/dast'

const body = z.strictObject({
  project_id: uuidSchema.optional(),
  ref: z.string().min(1).max(255).optional(),
  mode: z.enum(DAST_MODES).default('passive'),
})

export default defineEventHandler(async (event) => {
  const input = await readValidated(event, body)
  const actor = dastActor(event, input.mode === 'active' ? 'admin' : 'operator')
  try {
    const res = await launchDastScan(getPool(), getRouterParam(event, 'id') ?? '', { projectId: input.project_id, ref: input.ref, mode: input.mode }, actor)
    setResponseStatus(event, 202)
    return { scan_id: res.scanId, number: res.number, url: `/scans/${res.scanId}` }
  }
  catch (err) {
    mapDastError(err)
  }
})
