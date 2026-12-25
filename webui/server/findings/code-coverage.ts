// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Couverture du code (1.6.6, Q2) : d'après la dernière analyse terminée de la
// branche par défaut de chaque projet, hors analyses partielles d'une PR.

import { languageCoverage, type LanguageCoverage } from '#shared/code-coverage'
import type { Queryable } from '../utils/db'
import { codeTools, detectedLanguages, languageModules } from './coverage'

export interface ProjectCoverage {
  project_id: string
  project_name: string
  scan: { id: string, number: number, finished_at: string } | null
  languages: LanguageCoverage[]
  /** Règles dont le langage n'a pas pu être lu : elles ne comptent pour aucun. */
  unread_rules: number
  /** Le moteur a échoué sur les défauts témoins : rien n'est conclu. */
  witness_failed: boolean
}

export async function codeCoverage(db: Queryable, projectId: string | null): Promise<ProjectCoverage[]> {
  const { rows } = await db.query<{ project_id: string, project_name: string, detection: Parameters<typeof detectedLanguages>[0], scan_id: string | null, failed: string[] | null, number: number, finished_at: Date | null }>(
    `SELECT p.id AS project_id, p.name AS project_name, p.detection, l.id AS scan_id, l.number, l.finished_at,
            (SELECT array_agg(m.module_id ORDER BY m.module_id) FROM scan_modules m WHERE m.scan_id = l.id AND m.status NOT IN ('ok', 'pending', 'running')) AS failed
       FROM projects p
       LEFT JOIN LATERAL (
         SELECT s.id, s.number, s.finished_at FROM scans s
          WHERE s.project_id = p.id AND s.status = 'done' AND s.ref = p.default_branch AND NOT s.incremental
            AND EXISTS (SELECT 1 FROM scan_modules m WHERE m.scan_id = s.id AND m.status = 'ok')
          ORDER BY s.number DESC LIMIT 1) l ON true
      WHERE CASE WHEN $1::uuid IS NULL THEN p.archived_at IS NULL ELSE p.id = $1 END
      ORDER BY lower(p.name), p.id LIMIT 500`,
    [projectId],
  )
  const out: ProjectCoverage[] = []
  for (const r of rows) {
    const tools = r.scan_id ? await codeTools(db, r.scan_id) : []
    const languages = r.scan_id
      ? detectedLanguages(r.detection).map((l) => {
          const known = languageModules(l.language)
          return languageCoverage(l, tools, known, (r.failed ?? []).filter(id => known.includes(id)))
        })
      : []
    out.push({
      project_id: r.project_id,
      project_name: r.project_name,
      scan: r.scan_id ? { id: r.scan_id, number: r.number, finished_at: r.finished_at?.toISOString() ?? '' } : null,
      // Ce qui manque d'abord, puis les langages les plus présents.
      languages: languages.sort((a, b) => Number(a.covered) - Number(b.covered) || (b.files ?? 0) - (a.files ?? 0) || a.language.localeCompare(b.language)),
      unread_rules: tools.reduce((n, x) => n + (x.measured?.unread_rules ?? 0), 0),
      witness_failed: tools.some(x => x.measured?.witness === 'failed'),
    })
  }
  return out
}
