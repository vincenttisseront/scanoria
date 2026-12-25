// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.10 (Q3) : variantes d'un résultat confirmé, de la plus proche à la moins
// proche. « pattern » : même forme de code ; « rule » : même règle du même
// outil ; « weakness » : même faille (CWE) sur le même appel, par un autre
// outil ou une autre règle ; « custom » : trouvé par une règle gardée pour lui.

export const VARIANT_KINDS = ['pattern', 'custom', 'weakness', 'rule'] as const
export type VariantKind = (typeof VARIANT_KINDS)[number]
/** Catégories où un défaut de code peut se répéter ; les CVE ont la recherche F3. */
export const VARIANT_CATEGORIES = ['sast', 'quality', 'iac', 'ci', 'lint'] as const

export interface Variant {
  id: string
  project_id: string
  project_name: string
  kind: VariantKind
  tool: string
  rule_id: string
  title: string
  severity: string
  path: string | null
  start_line: number | null
}
export interface VariantOrigin extends Omit<Variant, 'kind'> { cwe: string[], confirmed_at: string | null, confirmed_by: string | null }
export interface VariantRule { ruleset_id: string, name: string, rule_id: string, version: number, active: boolean, open: number }
export interface VariantSummary extends VariantOrigin { same_project: number, other_projects: number, rules: number }
export interface VariantDetail {
  origin: VariantOrigin
  same_project: Variant[]
  other_projects: Variant[]
  /** Semblables déjà jugés dans tous les projets : un indice, pas une décision. */
  judged: { confirmed: number, false_positive: number }
  rules: VariantRule[]
  truncated: boolean
}
