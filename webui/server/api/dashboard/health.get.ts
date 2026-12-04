// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/dashboard/health (viewer) : santé globale du tableau de bord,
// état, score sur 100 et raisons classées (server/dashboard/health.ts).
// Des comptes et des noms de services, de modules et de bases seulement :
// aucun nom de projet, aucun titre de résultat.

import { defineEventHandler } from 'h3'
import { getConfig } from '../../utils/config'
import { getPool } from '../../utils/db'
import { requireRole } from '../../utils/http'
import { readPublishedState } from '../../utils/appliance'
import { readModulesState } from '../../utils/catalog'
import { collectHealthCounts, computeHealth } from '../../dashboard/health'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const cfg = getConfig()
  const [published, modules, counts] = await Promise.all([
    readPublishedState(cfg.stateFile),
    readModulesState(cfg.modulesStateFile).catch(() => null),
    collectHealthCounts(getPool()),
  ])
  return computeHealth({ now: Date.now(), published, modules, ...counts })
})
