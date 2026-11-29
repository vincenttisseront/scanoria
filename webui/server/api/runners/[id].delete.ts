// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// DELETE /api/runners/:id (admin) : retire un runner CI. La forge l'oublie
// quand elle le permet ; le helper arrête l'unité, supprime l'utilisateur et
// le jeton, et referme la sortie réseau.

import { defineEventHandler, getRouterParam, setResponseStatus } from 'h3'
import { getPool } from '../../utils/db'
import { forgeAccess } from '../../forges/index'
import { removeForgeRunners } from '../../forges/runners'
import { removeRegistration } from '../../runners/registrations'
import { mapRunnerError, runnerContext } from '../../runners/http'

export default defineEventHandler(async (event) => {
  const ctx = runnerContext(event)
  const pool = getPool()
  try {
    const out = await removeRegistration(pool, getRouterParam(event, 'id') ?? '', {
      ...ctx,
      removeFromForge: async (forge, scope, id) => removeForgeRunners(await forgeAccess(pool, forge), scope, id),
    })
    if (out.requestId) setResponseStatus(event, 202)
    return { registration: out.registration, request_id: out.requestId }
  }
  catch (err) {
    mapRunnerError(err)
  }
})
