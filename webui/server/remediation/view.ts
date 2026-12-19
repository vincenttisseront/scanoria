// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Lecture des remédiations (0.9, chantier C) pour la console et l'API :
// liste d'un projet (Renovate H8 et correctifs IA I4), remédiation active
// d'un résultat. Le diff affiché est celui qui a été vérifié (ou rejeté).

import type { Queryable } from '../utils/db'

export interface RemediationView {
  id: string
  project_id: string
  source: 'renovate' | 'ai-fix' | 'dependabot'
  state: string
  finding_id: string | null
  finding_title: string | null
  package: Record<string, unknown> | null
  diff: string | null
  verification: Record<string, unknown> | null
  verified_at: string | null
  verify_scan_id: string | null
  branch: string | null
  pr_number: number | null
  pr_url: string | null
  error: string | null
  model: string | null
  model_digest: string | null
  summary: string | null
  created_at: string
  updated_at: string
}

const ts = (c: string) => `to_char(${c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
const COLUMNS = `r.id::text, r.project_id::text, r.source, r.state, r.finding_id::text, f.title AS finding_title, r.package, r.diff, r.verification,
  ${ts('r.verified_at')} AS verified_at, r.verify_scan_id::text, r.branch,
  CASE WHEN r.pr_external_id ~ '^[0-9]{1,10}$' THEN r.pr_external_id::bigint END AS pr_number, r.pr_url, r.error,
  t.model, left(t.model_digest, 80) AS model_digest, t.output ->> 'summary' AS summary,
  ${ts('r.created_at')} AS created_at, ${ts('r.updated_at')} AS updated_at`
const FROM = `FROM remediations r LEFT JOIN findings f ON f.id = r.finding_id LEFT JOIN ai_tasks t ON t.id = r.ai_task_id`

export async function listRemediations(db: Queryable, projectId: string, opts: { state?: string | null, limit?: number } = {}): Promise<RemediationView[]> {
  const r = await db.query<RemediationView>(
    `SELECT ${COLUMNS} ${FROM} WHERE r.project_id = $1 AND ($2::text IS NULL OR r.state = $2)
      ORDER BY r.created_at DESC LIMIT $3`, [projectId, opts.state ?? null, Math.min(200, Math.max(1, opts.limit ?? 50))])
  return r.rows.map(x => ({ ...x, pr_number: x.pr_number === null ? null : Number(x.pr_number) }))
}

export interface FindingFix {
  remediation: RemediationView | null
  /** Tâche propose-fix la plus récente : en file, en cours, faite, en erreur ou écartée. */
  task: { id: string, status: string, error: string | null } | null
}

export async function findingFix(db: Queryable, findingId: string): Promise<FindingFix> {
  const r = await db.query<RemediationView>(
    `SELECT ${COLUMNS} ${FROM} WHERE r.finding_id = $1 AND r.source = 'ai-fix' ORDER BY r.created_at DESC LIMIT 1`, [findingId])
  const t = await db.query<{ id: string, status: string, error: string | null }>(
    `SELECT id::text, status, left(error, 200) AS error FROM ai_tasks
      WHERE kind = 'propose-fix' AND subject_type = 'finding' AND subject_id = $1 ORDER BY created_at DESC LIMIT 1`, [findingId])
  const rem = r.rows[0] ?? null
  return { remediation: rem && { ...rem, pr_number: rem.pr_number === null ? null : Number(rem.pr_number) }, task: t.rows[0] ?? null }
}
