// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : rapports mensuels vus par la console (liste, téléchargement du PDF
// après vérification de son empreinte, nouvelle production à la demande).

import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { reportPath, reportsDir } from './tick'

export const RegenerateBody = z.strictObject({
  period: z.string().regex(/^\d{4}-(0[1-9]|1[0-2])-01$/),
  project_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i).nullable().default(null),
})

export const ReportsQuery = z.strictObject({
  project_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(36),
})

export interface ReportView {
  id: string
  period: string
  project_id: string | null
  project_name: string | null
  status: string
  pdf_size: number | null
  error: string | null
  created_at: string
  ai_commented: boolean
  summary: { new: number, fixed: number, open: number, open_critical: number } | null
}

export async function listReports(db: Queryable, q: z.infer<typeof ReportsQuery>): Promise<ReportView[]> {
  const { rows } = await db.query<ReportView>(
    `SELECT r.id::text, to_char(r.period, 'YYYY-MM-DD') AS period, r.project_id::text, p.name AS project_name, r.status, r.pdf_size, r.error,
            to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
            EXISTS (SELECT 1 FROM ai_tasks t WHERE t.kind = 'comment-monthly-report' AND t.subject_type = 'report' AND t.subject_id = r.id::text AND t.status = 'done') AS ai_commented,
            CASE WHEN r.data IS NULL THEN NULL ELSE json_build_object(
              'new', (SELECT COALESCE(sum(v::int), 0) FROM jsonb_each_text(r.data->'findings'->'new_by_severity') x(k, v)),
              'fixed', (SELECT COALESCE(sum(v::int), 0) FROM jsonb_each_text(r.data->'findings'->'fixed_by_severity') x(k, v)),
              'open', (SELECT COALESCE(sum(v::int), 0) FROM jsonb_each_text(r.data->'findings'->'open_by_severity') x(k, v)),
              'open_critical', COALESCE((r.data->'findings'->'open_by_severity'->>'critical')::int, 0)) END AS summary
       FROM monthly_reports r LEFT JOIN projects p ON p.id = r.project_id
      WHERE ($1::uuid IS NULL OR r.project_id = $1)
      ORDER BY r.period DESC, r.project_id NULLS FIRST, p.name LIMIT $2`, [q.project_id ?? null, q.limit])
  return rows
}

/** PDF d'un rapport terminé, relu sur disque et contrôlé contre son empreinte ; null sinon. */
export async function readReportPdf(db: Queryable, id: string, dir = reportsDir()): Promise<{ pdf: Buffer, period: string, slug: string | null } | null> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) return null
  const r = (await db.query<{ pdf_sha256: string, period: string, slug: string | null }>(
    `SELECT r.pdf_sha256, to_char(r.period, 'YYYY-MM') AS period, p.slug FROM monthly_reports r LEFT JOIN projects p ON p.id = r.project_id
      WHERE r.id = $1 AND r.status = 'done'`, [id])).rows[0]
  if (!r) return null
  const pdf = await readFile(reportPath(id, dir)).catch(() => null)
  if (!pdf || createHash('sha256').update(pdf).digest('hex') !== r.pdf_sha256) return null
  return { pdf, period: r.period, slug: r.slug }
}
