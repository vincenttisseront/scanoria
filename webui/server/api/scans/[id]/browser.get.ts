// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/browser (operator, 1.1.43) : journal par étape des
// modules à navigateur confiné de l'analyse (agent navigateur) : heure,
// action, réussite, chemin de la page, origine (exploration, sonde, modèle),
// capture d'écran éventuelle. Relevé par le courtier : chemins seulement
// (segments en forme de jeton masqués), jamais le texte saisi. Consultation tracée. → {modules: [{module_id, steps}]}, vide sans navigateur.

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { auditScanAction, scanError, scanIdParam } from '../../../scans/api'
import { loadWorkerConfig } from '../../../scans/config'
import { readBrowserTraces } from '../../../scans/files'

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const r = await getPool().query('SELECT 1 FROM scans WHERE id = $1', [id])
  if (!r.rowCount) throw scanError(404, 'E_SCAN_NOT_FOUND')
  const modules = await readBrowserTraces(loadWorkerConfig().scanLogsDir, id)
  if (modules.length) await auditScanAction(event, auth, 'scan.browser-view', id, 'success', { modules: modules.map(m => m.module_id) })
  setHeader(event, 'cache-control', 'no-store')
  return { modules }
})
