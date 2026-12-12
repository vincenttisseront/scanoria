// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/modules/:module/shots/:shot (operator, 1.1.43) : capture
// d'écran d'une étape du navigateur confiné (JPEG, prise par le courtier,
// champs de saisie masqués), copiée et vérifiée par le worker. La consultation
// est tracée une fois pour l'analyse (journal par étape, scan.browser-view).

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { MODULE_ID_RE } from '#shared/schemas'
import { getPool } from '../../../../../../utils/db'
import { requireRole } from '../../../../../../utils/http'
import { scanError, scanIdParam } from '../../../../../../scans/api'
import { loadWorkerConfig } from '../../../../../../scans/config'
import { readBrowserShot } from '../../../../../../scans/files'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const moduleId = getRouterParam(event, 'module') ?? ''
  const shot = getRouterParam(event, 'shot') ?? ''
  if (!MODULE_ID_RE.test(moduleId) || !/^[0-9]{4}\.jpg$/.test(shot)) throw scanError(404, 'E_SCAN_SHOT')
  const r = await getPool().query('SELECT 1 FROM scans WHERE id = $1', [id])
  if (!r.rowCount) throw scanError(404, 'E_SCAN_SHOT')
  const data = await readBrowserShot(loadWorkerConfig().scanLogsDir, id, moduleId, shot)
  if (!data) throw scanError(404, 'E_SCAN_SHOT')
  setHeader(event, 'content-type', 'image/jpeg')
  setHeader(event, 'x-content-type-options', 'nosniff')
  setHeader(event, 'cache-control', 'no-store')
  return data
})
