// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/browser (operator, 1.1.43) : journal par étape des
// modules à navigateur confiné de l'analyse (agent navigateur) : heure,
// action, réussite, chemin de la page, origine (exploration, sonde, modèle),
// capture d'écran éventuelle, et depuis 1.1.44 le détail (élément visé, valeur
// envoyée, adresse, statut, boîte de dialogue, sonde, raison du modèle), masqué
// par le courtier (authentification de la cible et secrets courants). Depuis
// 1.1.45, pendant l'analyse : journal en direct publié par le runner (live: true).
// Consultation tracée (une fois par analyse terminée, pas à chaque rafraîchissement).
// → {live, modules: [{module_id, steps, updated?}]}, vide sans navigateur.

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { getPool } from '../../../utils/db'
import { requireRole } from '../../../utils/http'
import { auditScanAction, scanError, scanIdParam } from '../../../scans/api'
import { loadWorkerConfig } from '../../../scans/config'
import { readBrowserLive, readBrowserTraces } from '../../../scans/files'

// Analyse en cours (ingestion comprise) : direct du runner, ou relevé déjà copié par le worker ; jamais tracé.
const ACTIVE_STATUSES = ['dispatched', 'running', 'ingesting']

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'operator')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const r = await getPool().query<{ job_id: string | null, status: string }>('SELECT job_id::text, status FROM scans WHERE id = $1', [id])
  const scan = r.rows[0]
  if (!scan) throw scanError(404, 'E_SCAN_NOT_FOUND')
  setHeader(event, 'cache-control', 'no-store')
  const cfg = loadWorkerConfig()
  if (ACTIVE_STATUSES.includes(scan.status)) {
    const live = scan.job_id ? await readBrowserLive(cfg.scansDir, scan.job_id) : []
    return { live: true, modules: live.length ? live : await readBrowserTraces(cfg.scanLogsDir, id) }
  }
  const modules = await readBrowserTraces(cfg.scanLogsDir, id)
  if (modules.length) await auditScanAction(event, auth, 'scan.browser-view', id, 'success', { modules: modules.map(m => m.module_id) })
  return { live: false, modules }
})
