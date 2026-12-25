// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.12 (Q8) : contre-expertise d'un résultat par deux lectures séparées de
// l'IA. L'une cherche à le réfuter, l'autre à montrer l'attaque ; aucune ne
// connaît la réponse de l'autre. La conclusion est calculée ici, sans IA : si
// les deux ne s'accordent pas, une personne doit vérifier.

export const COUNTER_KINDS = ['refute-finding', 'prove-finding'] as const
export const COUNTER_CONCLUSIONS = ['check', 'likely-real', 'likely-false-positive'] as const
export type CounterConclusion = (typeof COUNTER_CONCLUSIONS)[number]
/** Catégories dont l'extrait de code peut être discuté : ni secrets, ni dépendances. */
export const COUNTER_CATEGORIES = ['sast', 'iac', 'ci'] as const

export interface CounterEvidence { quote: string, explanation: string }
export interface CounterSide {
  task_id: string
  holds: boolean
  summary: string
  evidence: CounterEvidence[]
  missing: string
  /** La réponse était tranchée, mais sans citation retrouvée dans le code. */
  downgraded: boolean
  feedback: { vote: 1 | -1, correction: string | null } | null
}
export interface CounterReview {
  conclusion: CounterConclusion
  /** both : chacune a trouvé des preuves ; neither : aucune. null si elles s'accordent. */
  disagreement: 'both' | 'neither' | null
  refute: CounterSide
  prove: CounterSide
}

export function conclude(refuted: boolean, proven: boolean): Pick<CounterReview, 'conclusion' | 'disagreement'> {
  if (refuted === proven) return { conclusion: 'check', disagreement: refuted ? 'both' : 'neither' }
  return { conclusion: proven ? 'likely-real' : 'likely-false-positive', disagreement: null }
}

export interface CounterReviewRow {
  id: string
  project_name: string
  title: string
  tool: string
  rule_id: string
  severity: string
  path: string | null
  start_line: number | null
  conclusion: CounterConclusion
  disagreement: 'both' | 'neither' | null
  refuted: boolean
  proven: boolean
  refute: string
  prove: string
  model: string | null
}
export interface CounterReviewList {
  enabled: boolean
  counts: Record<CounterConclusion, number>
  items: CounterReviewRow[]
  total: number
}
