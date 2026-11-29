// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Runners CI (0.9, chantier D, § 8, contrat 48) : constantes communes à la
// console, à son interface et au helper root (runners.py, mêmes valeurs).

/**
 * Version de la note de facturation GitHub (modules/github-runner/README.md),
 * vérifiée le 2026-11-29 sur la documentation officielle. Une nouvelle note
 * demande une nouvelle acceptation par un administrateur.
 */
export const GITHUB_BILLING_VERSION = '2026-11-29'
export const GITHUB_BILLING_SETTING = 'runners.github_billing_ack'
/** Sources officielles relevées pour la note (affichées dans la console). */
export const GITHUB_BILLING_SOURCES = [
  'https://docs.github.com/billing/managing-billing-for-github-actions/about-billing-for-github-actions',
  'https://docs.github.com/en/actions/concepts/billing-and-usage',
  'https://github.com/resources/insights/2026-pricing-changes-for-github-actions',
  'https://github.blog/changelog/2025-12-16-coming-soon-simpler-pricing-and-a-better-experience-for-github-actions/',
] as const

export const RUNNER_FORGES = ['forgejo', 'github'] as const
export type RunnerForge = (typeof RUNNER_FORGES)[number]
export const RUNNER_STATUSES = ['pending', 'registered', 'refused', 'removed', 'error'] as const
export type RunnerStatus = (typeof RUNNER_STATUSES)[number]
export const RUNNER_REFUSALS = ['public-repository', 'forge-unreachable', 'billing-unverified'] as const
export type RunnerRefusal = (typeof RUNNER_REFUSALS)[number]

/** Portée : une organisation ou un dépôt « propriétaire/dépôt » (contrainte de la migration 020). */
export const RUNNER_SCOPE_RE = /^[A-Za-z0-9._-]{1,100}(\/[A-Za-z0-9._-]{1,100})?$/
/** Étiquette de runner : jamais d'image imposée (« x:docker://… ») ni d'espace. */
export const RUNNER_LABEL_RE = /^[a-z0-9][a-z0-9_.-]{0,62}$/
/** Jeton accepté par le helper (même forme que runners.py TOKEN_RE). */
export const RUNNER_TOKEN_RE = /^[A-Za-z0-9_.-]{20,255}$/
export const DEFAULT_RUNNER_LABEL = 'scanoria'

export interface RunnerRegistration {
  id: string
  module_id: string
  forge_id: string
  forge_name: string
  forge_kind: RunnerForge
  scope: string
  labels: string[]
  status: RunnerStatus
  refused_reason: RunnerRefusal | null
  error: string | null
  created_at: string
  registered_at: string | null
  /** État publié par le helper : unité active, adresses épinglées (jamais de jeton). */
  active: boolean | null
  addresses: string[]
  /** Demande au helper en cours ou dernière, s'il y en a une. */
  request: { id: string, status: string, code: string | null } | null
}

export interface RunnerJob {
  id: string
  name: string
  status: string
  url: string | null
  created_at: string | null
}
