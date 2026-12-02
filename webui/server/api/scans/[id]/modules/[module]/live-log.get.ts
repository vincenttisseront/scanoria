// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/modules/:module/live-log (operator, 1.0.8) : fin du
// journal d'un module pendant l'analyse (64 Kio au plus), relue toutes les
// quelques secondes par la page de l'analyse. Le runner l'a masquée avec les
// secrets de la source ; le masquage commun est repassé. La console n'en garde
// rien (le fichier part avec les résultats du runner) ; le journal complet
// reste téléchargeable (et audité) à la fin de l'analyse.
// 204 : rien à montrer (module pas encore lancé, analyse terminée).

import { defineEventHandler, getRouterParam, setHeader, setResponseStatus } from 'h3'
import { MODULE_ID_RE } from '#shared/schemas'
import { getPool } from '../../../../../utils/db'
import { requireRole } from '../../../../../utils/http'
import { scanError, scanIdParam } from '../../../../../scans/api'
import { loadWorkerConfig } from '../../../../../scans/config'
import { readLiveLog } from '../../../../../scans/live'

export default defineEventHandler(async (event) => {
  requireRole(event, 'operator')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const moduleId = getRouterParam(event, 'module') ?? ''
  if (!MODULE_ID_RE.test(moduleId)) throw scanError(404, 'E_SCAN_LOG')
  const r = await getPool().query<{ job_id: string | null, status: string }>('SELECT job_id::text, status FROM scans WHERE id = $1', [id])
  const scan = r.rows[0]
  if (!scan) throw scanError(404, 'E_SCAN_NOT_FOUND')
  setHeader(event, 'cache-control', 'no-store')
  const text = scan.job_id && ['dispatched', 'running', 'ingesting'].includes(scan.status)
    ? await readLiveLog(loadWorkerConfig().scansDir, scan.job_id, moduleId)
    : null
  if (text === null) {
    setResponseStatus(event, 204)
    return null
  }
  setHeader(event, 'content-type', 'text/plain; charset=utf-8')
  return text
})
