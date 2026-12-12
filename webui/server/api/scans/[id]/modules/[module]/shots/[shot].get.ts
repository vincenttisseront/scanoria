// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/modules/:module/shots/:shot (operator, 1.1.43) : capture
// d'écran d'une étape du navigateur confiné (JPEG, prise par le courtier,
// champs de saisie masqués), copiée et vérifiée par le worker. La consultation
// est tracée une fois pour l'analyse (journal par étape, scan.browser-view).
// Depuis 1.1.45, pendant l'analyse, lue dans le résultat en cours du runner.

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { MODULE_ID_RE } from '#shared/schemas'
import { getPool } from '../../../../../../utils/db'
import { requireRole } from '../../../../../../utils/http'
import { scanError, scanIdParam } from '../../../../../../scans/api'
import { loadWorkerConfig } from '../../../../../../scans/config'
import { readBrowserShot, readLiveShot } from '../../../../../../scans/files'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const moduleId = getRouterParam(event, 'module') ?? ''
  const shot = getRouterParam(event, 'shot') ?? ''
  if (!MODULE_ID_RE.test(moduleId) || !/^[0-9]{4}\.jpg$/.test(shot)) throw scanError(404, 'E_SCAN_SHOT')
  const r = await getPool().query<{ job_id: string | null, status: string }>('SELECT job_id::text, status FROM scans WHERE id = $1', [id])
  const scan = r.rows[0]
  if (!scan) throw scanError(404, 'E_SCAN_SHOT')
  const cfg = loadWorkerConfig()
  // 1.1.45 : pendant l'analyse, capture lue dans le répertoire de résultat de la tâche en cours.
  // Ingestion : la capture peut être déjà copiée ou pas encore ; les deux emplacements sont essayés.
  const live = scan.job_id && ['dispatched', 'running', 'ingesting'].includes(scan.status)
    ? await readLiveShot(cfg.scansDir, scan.job_id, moduleId, shot)
    : null
  const data = live ?? await readBrowserShot(cfg.scanLogsDir, id, moduleId, shot)
  if (!data) throw scanError(404, 'E_SCAN_SHOT')
  setHeader(event, 'content-type', 'image/jpeg')
  setHeader(event, 'x-content-type-options', 'nosniff')
  setHeader(event, 'cache-control', 'no-store')
  return data
})
