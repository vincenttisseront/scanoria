// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.6 (W18) : forme des faits d'un résumé de veille hebdomadaire et vue
// envoyée à l'IA. Sans dépendance (hors types partagés) : lu par la tâche IA
// summarize-veille sans charger la file IA ni les notifications.

import type { AlertReason } from '#shared/veille'

export interface DigestAdvisory {
  key: string
  title: string
  severity: string
  risk: AlertReason[]
  kev: boolean
  maturity: number | null
  threat: number | null
  project_count: number
  projects: { slug: string, name: string }[]
  components: string[]
}

export interface DigestFacts {
  advisories_new: number
  advisories_new_high_risk: number
  projects_touched: number
  alerts: number
  alerts_by_reason: Record<AlertReason, number>
  fixed: number
  fixed_advisories: number
  open_advisories: number
  open_high_risk: number
  withdrawn: number
  stale_sources: string[]
}

export interface DigestData {
  schema: 'scanoria-veille-digest/1'
  week: string
  period_start: string
  period_end: string
  facts: DigestFacts
  top: DigestAdvisory[]
  /** Plus de résultats ouverts que la limite : les plus récents seulement. */
  truncated: boolean
}

/** Entrée de la tâche IA : faits et avis de la semaine (métadonnées : identifiants, titres publics, composants, projets). */
export interface DigestAiInput {
  week: string
  facts: DigestFacts
  top: { key: string, title: string, severity: string, risk: AlertReason[], kev: boolean, maturity: number | null, threat: number | null, projects: string[], components: string[] }[]
}

export function aiInputOf(d: DigestData): DigestAiInput {
  return {
    week: d.week,
    facts: d.facts,
    top: d.top.map(a => ({ key: a.key, title: a.title, severity: a.severity, risk: a.risk, kev: a.kev, maturity: a.maturity, threat: a.threat, projects: a.projects.map(p => p.slug), components: a.components })),
  }
}
