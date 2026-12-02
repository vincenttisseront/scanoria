// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// GET /api/scans/:id/report (viewer) : rapport d'une analyse (§ 6.3).
// format=html (défaut, page imprimable ouverte dans le navigateur) ou pdf
// (fichier téléchargé) ; locale=fr|en, sinon la langue de l'utilisateur ;
// download=true sert aussi la page HTML en pièce jointe. La page HTML n'a
// aucun script ni ressource externe : son en-tête CSP n'autorise que ses
// propres styles. Audité (scans.report).

import { defineEventHandler, getRouterParam, setHeader } from 'h3'
import { z } from 'zod'
import { getPool } from '../../../utils/db'
import { clientAddress, queryValidated, requireRole } from '../../../utils/http'
import { writeAudit } from '../../../utils/audit'
import { scanError, scanIdParam } from '../../../scans/api'
import { buildScanReport, scanReportHtml, scanReportPdf } from '../../../reports/scan-report'

const reportQuery = z.strictObject({
  format: z.enum(['html', 'pdf']).default('html'),
  locale: z.enum(['fr', 'en']).optional(),
  download: z.enum(['true', 'false']).optional(),
})

const safeName = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, '_')

export default defineEventHandler(async (event) => {
  const auth = requireRole(event, 'viewer')
  const id = scanIdParam(getRouterParam(event, 'id'))
  const q = queryValidated(event, reportQuery)
  const locale = q.locale ?? (auth.user.locale === 'en' ? 'en' : 'fr')
  const pool = getPool()
  const data = await buildScanReport(pool, id, locale)
  if (!data) throw scanError(404, 'E_SCAN_NOT_FOUND')
  await writeAudit(pool, {
    actor: { type: 'user', userId: auth.user.id, username: auth.user.username, ip: clientAddress(event) },
    action: 'scans.report',
    outcome: 'success',
    targetType: 'scan',
    targetId: id,
    details: { format: q.format, locale, findings: data.findings.length },
  })
  const stem = `${safeName(data.project.slug)}-${data.scan.number}-rapport`
  setHeader(event, 'cache-control', 'no-store')
  setHeader(event, 'x-content-type-options', 'nosniff')
  if (q.format === 'pdf') {
    setHeader(event, 'content-type', 'application/pdf')
    setHeader(event, 'content-disposition', `attachment; filename="${stem}.pdf"`)
    return Buffer.from(await scanReportPdf(data))
  }
  setHeader(event, 'content-type', 'text/html; charset=utf-8')
  setHeader(event, 'content-security-policy', 'default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'; frame-ancestors \'none\'')
  setHeader(event, 'content-disposition', `${q.download === 'true' ? 'attachment' : 'inline'}; filename="${stem}.html"`)
  return scanReportHtml(data)
})
