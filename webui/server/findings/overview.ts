// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vues d'ensemble des résultats (1.1) :
// - regroupement par fichier, module ou gravité, avec les compteurs par
//   gravité de chaque groupe, sous les mêmes filtres que la liste ;
// - tendance des résultats ouverts par projet sur les N derniers jours.
// Lecture seule ; aucune nouvelle table.

import type { Queryable } from '../utils/db'
import { intelJoin } from '../intel/lookup'
import { findingsWhere, type FindingFilter } from './triage'
import { testNoiseSql } from './test-noise'
import { COUNTERS, maskReasonSql } from './todo-view'

export const GROUP_BY = ['file', 'tool', 'severity'] as const
export type GroupBy = typeof GROUP_BY[number]

export interface FindingGroupCount {
  key: string | null
  total: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

const GROUP_KEY: Record<GroupBy, string> = {
  // Fichier, ou paquet pour une dépendance sans chemin.
  file: `COALESCE(f.path, CASE WHEN f.package IS NOT NULL THEN (f.package->>'name') || '@' || COALESCE(f.package->>'version', '?') END)`,
  tool: 'f.tool',
  severity: 'f.severity',
}
const ORDER: Record<GroupBy, string> = {
  severity: `CASE key WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC`,
  file: 'critical DESC, high DESC, medium DESC, low DESC, total DESC',
  tool: 'critical DESC, high DESC, medium DESC, low DESC, total DESC',
}
export const MAX_GROUPS = 200

/** Groupes ordonnés par gravité (critique puis élevée…), puis par nombre. */
export async function groupFindings(db: Queryable, by: GroupBy, filter: Omit<FindingFilter, 'limit' | 'offset' | 'grouped'>): Promise<{ groups: FindingGroupCount[], total_groups: number }> {
  const params: unknown[] = []
  const clause = findingsWhere(filter, params)
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const r = await db.query<FindingGroupCount & { total_groups: number }>(
    `WITH g AS (
       SELECT ${GROUP_KEY[by]} AS key,
              count(*)::int AS total,
              count(*) FILTER (WHERE f.severity = 'critical')::int AS critical,
              count(*) FILTER (WHERE f.severity = 'high')::int AS high,
              count(*) FILTER (WHERE f.severity = 'medium')::int AS medium,
              count(*) FILTER (WHERE f.severity = 'low')::int AS low,
              count(*) FILTER (WHERE f.severity = 'info')::int AS info
         FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')} ${clause}
        GROUP BY 1
     )
     SELECT g.*, (SELECT count(*) FROM g)::int AS total_groups FROM g
      ORDER BY ${ORDER[by]}, key NULLS LAST
      LIMIT ${MAX_GROUPS}`,
    params,
  )
  return {
    groups: r.rows.map(({ total_groups: _t, ...g }) => g),
    total_groups: r.rows[0]?.total_groups ?? 0,
  }
}

export interface ProjectTrend {
  project_id: string
  project_name: string
  /** Résultats ouverts à la fin de chaque jour, du plus ancien au plus récent. */
  open: number[]
  /** Dont critiques et élevés. */
  severe: number[]
}

/**
 * Résultats ouverts (nouveau ou confirmé, hors « info ») à la fin de chaque
 * jour : apparus ce jour-là ou avant, et pas encore fermés (corrigé, faux
 * positif ou accepté) à cette date. La date de fermeture est celle du dernier
 * changement de statut : une réouverture compte depuis la découverte. Un
 * résultat masqué aujourd'hui de « À corriger » est absent de toute la courbe,
 * comme les résultats de tests : pas de fausse marche le jour où il est masqué.
 */
export async function findingTrends(db: Queryable, days: number): Promise<{ days: string[], projects: ProjectTrend[] }> {
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.6.20
  const r = await db.query<{ project_id: string, project_name: string, day: string, open: number, severe: number }>(
    `WITH masked AS MATERIALIZED (
       -- 1.4.9 : ouverts mais masqués de « À corriger », lus une fois et non pour chaque jour
       SELECT f.id FROM findings f ${intelJoin('f')}
        WHERE f.status IN ('new', 'confirmed') AND ${maskReasonSql(COUNTERS)} IS NOT NULL),
     d AS (SELECT generate_series(current_date - ($1::int - 1), current_date, interval '1 day')::date AS day)
     SELECT p.id AS project_id, p.name AS project_name, to_char(d.day, 'YYYY-MM-DD') AS day,
            count(f.id)::int AS open,
            count(f.id) FILTER (WHERE f.severity IN ('critical', 'high'))::int AS severe
       FROM projects p
      CROSS JOIN d
       LEFT JOIN findings f
         ON f.project_id = p.id
        AND f.severity <> 'info'
        AND f.created_at < d.day + 1
        AND NOT ${testNoiseSql()}
        AND NOT EXISTS (SELECT 1 FROM masked m WHERE m.id = f.id)
        AND (f.status IN ('new', 'confirmed')
             OR (f.status = 'accepted' AND f.status_until < current_date)
             OR COALESCE(f.status_at, f.updated_at) >= d.day + 1)
      WHERE p.archived_at IS NULL
      GROUP BY p.id, p.name, d.day
      ORDER BY p.name, p.id, d.day`,
    [days],
  )
  const byProject = new Map<string, ProjectTrend>()
  const dayList: string[] = []
  for (const row of r.rows) {
    let t = byProject.get(row.project_id)
    if (!t) {
      t = { project_id: row.project_id, project_name: row.project_name, open: [], severe: [] }
      byProject.set(row.project_id, t)
    }
    t.open.push(row.open)
    t.severe.push(row.severe)
    if (byProject.size === 1) dayList.push(row.day)
  }
  // Projets les plus exposés d'abord : graves aujourd'hui, puis ouverts.
  const projects = [...byProject.values()].sort((a, b) => (b.severe.at(-1)! - a.severe.at(-1)!) || (b.open.at(-1)! - a.open.at(-1)!) || a.project_name.localeCompare(b.project_name))
  return { days: dayList, projects }
}
