// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Formes des réponses lues par le tableau de bord (server/dashboard/*.ts,
// server/findings/overview.ts).

export type Verdict = 'passed' | 'failed' | 'inconclusive'

export interface HealthReason {
  code: string
  level: 'warning' | 'critical'
  weight: number
  params: Record<string, string | number>
  to: string
}

export interface Health {
  level: 'good' | 'warning' | 'critical'
  score: number
  reasons: HealthReason[]
  checks: string[]
  generated_at: string
}

export interface OverviewProject {
  id: string
  slug: string
  name: string
  verdict: Verdict | null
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
  verdict: Verdict | null
  queued_at: string
  started_at: string | null
  finished_at: string | null
}

export interface Overview {
  generated_at: string
  findings: { open: number, critical: number, high: number, medium: number, low: number, info: number, secrets: number, malicious: number }
  projects: { total: number, passed: number, failed: number, inconclusive: number, never: number }
  scans: { running: number, queued: number, done_24h: number, error_24h: number }
  top_projects: OverviewProject[]
  recent_scans: OverviewScan[]
}

export interface Trend {
  project_id: string
  project_name: string
  open: number[]
  severe: number[]
}

export interface TrendResponse {
  days: string[]
  projects: Trend[]
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
