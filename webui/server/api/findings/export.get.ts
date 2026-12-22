// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/findings/export (viewer) : la vue des résultats en fichier
// téléchargeable, avec les filtres de GET /api/findings (sans pagination).
// format=csv | json | sarif ; grouped (vue consolidée F16) vaut true par
// défaut ; scan_id limite l'export à une analyse. Plafond MAX_EXPORT_ROWS,
// signalé dans le fichier (truncated). Audité.

import { defineEventHandler, setHeader } from 'h3'
import { z } from 'zod'
import { getPool } from '../../utils/db'
import { clientAddress, queryValidated, requireRole } from '../../utils/http'
import { scanError } from '../../scans/api'
import { writeAudit } from '../../utils/audit'
import { findingQuerySchema } from '../../findings/schemas'
import { defaultView } from '../../findings/todo-view'
import { ownerAliases } from '../../findings/owners'
import { collectExport, EXPORT_FORMATS, findingsCsv, findingsJson, withMessages, findingsSarif, type ExportScan } from '../../findings/export'

const exportQuerySchema = findingQuerySchema.omit({ limit: true, offset: true }).extend({
  format: z.enum(EXPORT_FORMATS).default('csv'),
  // Point-virgule : séparateur attendu par un tableur en français.
  delimiter: z.enum(['comma', 'semicolon']).default('comma'),
})

const TYPES = {
  csv: 'text/csv; charset=utf-8',
  json: 'application/json; charset=utf-8',
  sarif: 'application/sarif+json; charset=utf-8',
} as const

const safeName = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, '_')

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const { mine, format, delimiter, grouped, ...q } = queryValidated(event, exportQuerySchema)
  const pool = getPool()
  let scan: ExportScan | null = null
  if (q.scan_id) {
    const r = await pool.query<ExportScan>(
      `SELECT s.id, s.number, p.slug AS project_slug, p.name AS project_name
         FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = $1`, [q.scan_id])
    scan = r.rows[0] ?? null
    if (!scan) throw scanError(404, 'E_SCAN_NOT_FOUND')
  }
  const consolidated = grouped ?? true
  const me = mine ? { userId: auth.user.id, aliases: await ownerAliases(pool, auth.user.id) } : undefined
  const view = defaultView(q)
  const exp = await collectExport(pool, { ...q, view, grouped: consolidated, mine: me })
  const now = new Date()
  let body: string
  if (format === 'csv') body = findingsCsv(exp.items, delimiter === 'semicolon' ? ';' : ',')
  else if (format === 'json') body = JSON.stringify(findingsJson(await withMessages(pool, exp), { grouped: consolidated, scan, generatedAt: now, view }), null, 2)
  else body = JSON.stringify(await findingsSarif(pool, exp, scan?.id ?? null), null, 2)
  await writeAudit(pool, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'findings.export',
    outcome: 'success',
    targetType: scan ? 'scan' : null,
    targetId: scan?.id ?? null,
    details: { format, consolidated, view, rows: exp.items.length, truncated: exp.truncated },
  })
  const stem = scan
    ? `${safeName(scan.project_slug)}-${scan.number}-${consolidated ? 'consolide' : 'resultats'}`
    : `scanoria-resultats-${now.toISOString().slice(0, 10)}`
  const ext = format === 'sarif' ? 'sarif' : format
  setHeader(event, 'content-type', TYPES[format])
  setHeader(event, 'content-disposition', `attachment; filename="${stem}.${ext}"`)
  setHeader(event, 'cache-control', 'no-store')
  return body
})
