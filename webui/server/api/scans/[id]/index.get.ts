// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id (viewer) : état, plan figé (G11), modules (état, durée,
// journal), couverture (G15), position dans la file et verdict brut.
// 1.0.8 : pendant l'exécution, « live » donne l'avancement relevé par le
// runner (phase, modules en cours et terminés, durées, résultats), et les
// trous de couverture d'une catégorie nomment les modules qui la couvriraient.

import { defineEventHandler, getRouterParam } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { getScan, scanError, scanIdParam } from '../../../scans/api'
import { loadWorkerConfig } from '../../../scans/config'
import { readLiveProgress } from '../../../scans/live'
import { categoryModules } from '../../../scans/gap-hints'

export default defineEventHandler(async (event) => {
  requireRole(event, 'viewer')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const pool = getPool()
  const scan = await getScan(pool, id)
  if (!scan) throw scanError(404, 'E_SCAN_NOT_FOUND')
  let live = null
  if (['dispatched', 'running', 'ingesting'].includes(scan.status)) {
    const job = await pool.query<{ job_id: string | null }>('SELECT job_id::text FROM scans WHERE id = $1', [id])
    const jobId = job.rows[0]?.job_id
    if (jobId) live = await readLiveProgress(loadWorkerConfig().scansDir, jobId).catch(() => null)
  }
  return { ...scan, live, gap_hints: await categoryModules(scan).catch(() => ({})) }
})
