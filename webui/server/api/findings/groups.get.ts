// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/groups?by=file|tool|severity (viewer) : résultats regroupés
// par fichier, module ou gravité, avec les compteurs par gravité ; mêmes
// filtres que GET /api/findings. 200 groupes au plus, les plus graves d'abord.

import { defineEventHandler } from 'h3'
import { getPool } from '../../utils/db'
import { queryValidated, requireRole } from '../../utils/http'
import { groupFindings } from '../../findings/overview'
import { findingGroupQuerySchema } from '../../findings/schemas'
import { defaultView } from '../../findings/todo-view'
import { ownerAliases } from '../../findings/owners'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const { by, mine, ...q } = queryValidated(event, findingGroupQuerySchema)
  const pool = getPool()
  const me = mine ? { userId: auth.user.id, aliases: await ownerAliases(pool, auth.user.id) } : undefined
  return { by, ...(await groupFindings(pool, by, { ...q, view: defaultView(q), mine: me })) }
})
