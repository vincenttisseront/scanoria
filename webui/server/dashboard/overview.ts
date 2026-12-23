// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Synthèse du tableau de bord (1.4.18) : les chiffres clés et les deux listes
// de la page, en une lecture.
// - Résultats « À corriger » par gravité : même calcul que la page Résultats
//   (findingsSummary), tous projets actifs confondus.
// - Projets par dernier verdict : même définition que la santé globale
//   (lastVerdicts), plus ceux qui n'ont encore aucun verdict.
// - Analyses : en cours, en attente, terminées et en erreur sur 24 heures,
//   hors analyses d'essai, de vérification, de remédiation et locales, comme
//   la page Analyses.
// - Projets les plus exposés d'abord et dernières analyses.
// Projets actifs seulement, partout : un projet archivé ne compte nulle part.
// Lecture seule ; rien ici n'entre dans un verdict.

import type { Queryable } from '../utils/db'
import { findingsSummary } from '../findings/triage'
import { lastVerdicts, type LastVerdict } from './health'

export const TOP_PROJECTS = 8
export const RECENT_SCANS = 8

export interface OverviewProject {
  id: string
  slug: string
  name: string
  /** Dernier verdict rendu ; null tant qu'aucune analyse n'a rendu de verdict. */
  verdict: LastVerdict['verdict'] | null
  verdict_at: string | null
  open: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface OverviewScan {
  id: string
  project_id: string
  project_name: string
  number: number
  trigger: string
  ref: string
  profile: string
  status: string
  verdict: LastVerdict['verdict'] | null
  queued_at: string
  started_at: string | null
  finished_at: string | null
}

export interface DashboardOverview {
  generated_at: string
  findings: { open: number, critical: number, high: number, medium: number, low: number, info: number, secrets: number, malicious: number }
  projects: { total: number, passed: number, failed: number, inconclusive: number, never: number }
  scans: { running: number, queued: number, done_24h: number, error_24h: number }
  top_projects: OverviewProject[]
  recent_scans: OverviewScan[]
}

type ScanRow = Omit<OverviewScan, 'queued_at' | 'started_at' | 'finished_at'> & { queued_at: Date, started_at: Date | null, finished_at: Date | null }

export async function dashboardOverview(db: Queryable, now = Date.now()): Promise<DashboardOverview> {
  const [summary, last, activity, recent] = await Promise.all([
    findingsSummary(db),
    lastVerdicts(db),
    db.query<{ running: number, queued: number, done_24h: number, error_24h: number }>(
      `SELECT count(*) FILTER (WHERE s.status IN ('dispatched', 'running', 'ingesting'))::int AS running,
              count(*) FILTER (WHERE s.status = 'queued')::int AS queued,
              count(*) FILTER (WHERE s.status = 'done' AND s.finished_at > now() - interval '24 hours')::int AS done_24h,
              count(*) FILTER (WHERE s.status = 'error' AND s.finished_at > now() - interval '24 hours')::int AS error_24h
         FROM scans s JOIN projects p ON p.id = s.project_id
        WHERE p.archived_at IS NULL AND s.trigger NOT IN ('trial', 'verify', 'remediation', 'local')
          AND (s.status IN ('queued', 'dispatched', 'running', 'ingesting') OR s.finished_at > now() - interval '24 hours')`),
    db.query<ScanRow>(
      `SELECT s.id, s.project_id, p.name AS project_name, s.number, s.trigger, s.ref, pr.slug AS profile, s.status, s.verdict,
              s.queued_at, s.started_at, s.finished_at
         FROM scans s JOIN projects p ON p.id = s.project_id JOIN profiles pr ON pr.id = s.profile_id
        WHERE p.archived_at IS NULL AND s.trigger NOT IN ('trial', 'verify', 'remediation', 'local')
        ORDER BY s.queued_at DESC, s.number DESC LIMIT $1`, [RECENT_SCANS]),
  ])

  const verdictOf = new Map(last.map(l => [l.project_id, l]))
  const projects: OverviewProject[] = summary.map((p) => {
    const v = verdictOf.get(p.project_id)
    return {
      id: p.project_id, slug: p.project_slug, name: p.project_name,
      verdict: v?.verdict ?? null, verdict_at: v?.finished_at ?? null,
      open: p.open, critical: p.critical, high: p.high, medium: p.medium, low: p.low, info: p.info,
    }
  })
  const count = (verdict: OverviewProject['verdict']) => projects.filter(p => p.verdict === verdict).length
  const sum = (key: 'open' | 'critical' | 'high' | 'medium' | 'low' | 'info' | 'secrets_to_revoke' | 'malicious') =>
    summary.reduce((n, p) => n + p[key], 0)
  // Les plus exposés d'abord : critiques, puis élevés, puis nombre de résultats à corriger.
  const top = [...projects]
    .sort((a, b) => b.critical - a.critical || b.high - a.high || b.open - a.open || a.name.localeCompare(b.name))
    .slice(0, TOP_PROJECTS)

  // Un agrégat sans GROUP BY rend toujours une ligne.
  const scans = activity.rows[0] ?? { running: 0, queued: 0, done_24h: 0, error_24h: 0 }
  return {
    generated_at: new Date(now).toISOString(),
    findings: {
      open: sum('open'), critical: sum('critical'), high: sum('high'), medium: sum('medium'), low: sum('low'), info: sum('info'),
      secrets: sum('secrets_to_revoke'), malicious: sum('malicious'),
    },
    projects: { total: projects.length, passed: count('passed'), failed: count('failed'), inconclusive: count('inconclusive'), never: count(null) },
    scans,
    top_projects: top,
    recent_scans: recent.rows.map(s => ({
      ...s,
      queued_at: s.queued_at.toISOString(),
      started_at: s.started_at?.toISOString() ?? null,
      finished_at: s.finished_at?.toISOString() ?? null,
    })),
  }
}
