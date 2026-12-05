// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// POST /api/catalog/updates/policy (admin) : demande set-module-update-policy
// (mise à jour automatique des modules, fenêtre de maintenance, modules gelés).

import { defineEventHandler } from 'h3'
import { readValidated } from '../../../utils/http'
import { submitHelperAction } from '../../../utils/helper-actions'
import { requestParamSchemas } from '#shared/schemas'

export default defineEventHandler(async (event) => {
  const params = await readValidated(event, requestParamSchemas['set-module-update-policy'])
  return submitHelperAction(event, 'set-module-update-policy', params)
})
