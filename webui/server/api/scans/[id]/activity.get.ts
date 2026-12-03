// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/activity?attempt=<n>&offset=<octets> (viewer, 1.1.8) :
// journal d'activité de l'analyse, par morceaux de 256 Kio au plus. La page
// de l'analyse le relit toutes les secondes pendant l'exécution (fenêtre
// « Activité en direct »), en reprenant au curseur rendu (attempt, next).
// Les lignes de sortie des conteneurs (stdout, stderr) ne sont rendues qu'aux
// opérateurs, comme les journaux des modules ; un lecteur voit les étapes.
// Tout est masqué deux fois : par le runner (secrets connus de l'analyse) et
// ici (identifiants dans une URL, en-têtes, clés privées). Rien n'est stocké.
// attempts : tentatives qui ont un journal (gardé par le worker, ou celle en
// cours) ; vide pour une analyse antérieure à la 1.1.8.

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { z } from 'zod'
import { hasRole } from '#shared/schemas'
import { getPool } from '../../../utils/db'
import { queryValidated, requireRole } from '../../../utils/http'
import { scanError, scanIdParam } from '../../../scans/api'
import { loadWorkerConfig } from '../../../scans/config'
import { archivedAttempts, readActivity } from '../../../scans/activity'

const Query = z.strictObject({
  attempt: z.coerce.number().int().min(1).max(9999).optional(),
  offset: z.coerce.number().int().min(0).max(64 * 1024 * 1024).default(0),
})
const ACTIVE = ['dispatched', 'running', 'ingesting']

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const q = queryValidated(event, Query)
  const r = await getPool().query<{ job_id: string | null, status: string, attempt: number }>(
    'SELECT job_id::text, status, attempt FROM scans WHERE id = $1', [id])
  const scan = r.rows[0]
  if (!scan) throw scanError(404, 'E_SCAN_NOT_FOUND')
  setHeader(event, 'cache-control', 'no-store')
  const cfg = loadWorkerConfig()
  const attempts = await archivedAttempts(cfg.scanLogsDir, id)
  // Tentative en cours (ou annulée) : fichier du runner tant qu'il n'est pas gardé.
  const current = scan.job_id && (ACTIVE.includes(scan.status) || scan.status === 'cancelled') ? scan.attempt : null
  if (current !== null && !attempts.includes(current)) attempts.push(current)
  attempts.sort((a, b) => a - b)
  const attempt = q.attempt ?? attempts[0]
  const live = ACTIVE.includes(scan.status)
  if (attempt === undefined || !attempts.includes(attempt)) {
    return { attempts, attempt: attempt ?? null, events: [], next: q.offset, eof: true, live }
  }
  const chunk = await readActivity({
    scansDir: cfg.scansDir,
    logsDir: cfg.scanLogsDir,
    scanId: id,
    jobId: attempt === current ? scan.job_id : null,
    attempt,
    offset: q.offset,
    withOutput: hasRole(auth.user.role, 'operator'),
  })
  if (!chunk) return { attempts, attempt, events: [], next: q.offset, eof: true, live }
  return { attempts, attempt, events: chunk.events, next: chunk.next, eof: chunk.eof, live }
})
