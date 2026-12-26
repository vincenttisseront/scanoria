// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.14 (Q10) : preuve croisée. Un défaut lu dans le code et une faille
// constatée sur l'application en ligne, de même nature et sur la même route,
// sont reliés. « proven » : la route mène à ce code et la donnée est la même,
// ou la CVE du composant a répondu en ligne ; « probable » : même nature, mais
// le lien s'arrête à la route ou aux fichiers importés. L'absence de lien ne
// dit rien : la route n'a peut-être pas été testée.

import type { SeverityCounts } from './online'

export const PROOF_LEVELS = ['proven', 'probable'] as const
export type ProofLevel = (typeof PROOF_LEVELS)[number]
export const PROOF_FILTERS = ['proven', 'probable', 'any'] as const
export type ProofFilter = (typeof PROOF_FILTERS)[number]

/** route : dans la fonction de la route ; import : fichier atteint depuis le fichier de la route ; cve : même vulnérabilité. */
export const PROOF_BASES = ['route', 'import', 'cve'] as const
export type ProofBasis = (typeof PROOF_BASES)[number]

/** Route touchée par un résultat dynamique, déclarée par l'outil. */
export interface Endpoint {
  method: string | null
  path: string
  param: string | null
  /** Relevé par l'outil lui-même ; faux : peu sûr, ou déclaré par un modèle d'IA. */
  observed: boolean
}

export interface ProofRoute { method: string, path: string, file: string, line: number }

export interface ProofSide {
  id: string
  title: string
  severity: keyof SeverityCounts
  tool: string
  path: string | null
  start_line: number | null
}

export interface Proof {
  level: ProofLevel
  basis: ProofBasis
  /** Route déclarée par le code ; null pour une CVE. */
  route: ProofRoute | null
  code: ProofSide
  online: ProofSide & { endpoint: Endpoint | null, application: { id: string, name: string } | null, seen_at: string }
}

/**
 * Ce qui empêche de prouver quoi que ce soit dans un projet : aucune application
 * déclarée, jamais atteinte par un test, testée en lecture seule seulement (un
 * test passif n'envoie aucune attaque), ou aucune route relevée dans le code.
 */
export const PROOF_BLOCKERS = ['no-application', 'never-reached', 'passive-only', 'no-routes'] as const
export type ProofBlocker = (typeof PROOF_BLOCKERS)[number]

export interface ProofProject {
  project_id: string
  project_name: string
  /** Défauts ouverts du code dont la nature peut être constatée en ligne. */
  candidates: number
  proven: number
  probable: number
  blocker: ProofBlocker | null
}

export interface ProofOverview {
  /** Un élément par défaut du code, le plus sûr puis le plus grave d'abord. */
  items: { project_id: string, project_name: string, code: ProofSide, level: ProofLevel, proofs: Proof[] }[]
  truncated: boolean
  projects: ProofProject[]
}
