// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.1 (docs/VEILLE.md) : maturité d'exploitation (W7) et indice de menace
// (W14), calculés sans IA à partir des sources de veille. Même calcul que la
// requête SQL de server/intel/lookup.ts (threatSql), vérifié par les tests.
// L'indice relève la priorité, ne baisse jamais une gravité, et n'a d'effet sur
// le verdict que par les règles de gate exploit_maturity_block_from et
// threat_block_from, vides par défaut.

/** Maturité d'exploitation : 0 aucune connue, 1 preuve de concept, 2 exploit outillé, 3 exploitée. */
export type Maturity = 0 | 1 | 2 | 3
export const MATURITY_POINTS: Record<Maturity, number> = { 0: 0, 1: 15, 2: 30, 3: 45 }
export const EPSS_POINTS = 30
export const AUTOMATABLE_POINTS = 10
export const TOTAL_IMPACT_POINTS = 5
export const CRITICALITY_POINTS = 5

export type ThreatFactorCode = 'exploited' | 'weaponized' | 'poc' | 'epss' | 'automatable' | 'total-impact' | 'critical-path'
export interface ThreatFactor { code: ThreatFactorCode, points: number }
export interface ThreatInput {
  maturity: number | null
  epss: number | null
  automatable?: boolean | null
  total_impact?: boolean | null
  /** P1 : score de criticité du résultat (0–3). */
  criticality?: number | null
}

const MATURITY_CODE: Record<1 | 2 | 3, ThreatFactorCode> = { 1: 'poc', 2: 'weaponized', 3: 'exploited' }

/** Points EPSS : arrondi de epss × 30, epss lu à 6 décimales (comme en SQL). */
export function epssPoints(epss: number | null | undefined): number {
  if (typeof epss !== 'number' || !Number.isFinite(epss)) return 0
  return Math.round((Math.round(Math.min(1, Math.max(0, epss)) * 1e6) * EPSS_POINTS) / 1e6)
}

/**
 * Indice de menace 0–100 et ses facteurs, du plus lourd au plus léger ; null
 * quand aucune source ne connaît la vulnérabilité (inconnu n'est jamais nul).
 */
export function threatIndex(i: ThreatInput): { score: number, factors: ThreatFactor[] } | null {
  if (i.maturity === null && i.epss === null) return null
  const factors: ThreatFactor[] = []
  const m = Math.max(0, Math.min(3, Math.trunc(i.maturity ?? 0))) as Maturity
  if (m > 0) factors.push({ code: MATURITY_CODE[m as 1 | 2 | 3], points: MATURITY_POINTS[m] })
  const e = epssPoints(i.epss)
  if (e > 0) factors.push({ code: 'epss', points: e })
  if (i.automatable) factors.push({ code: 'automatable', points: AUTOMATABLE_POINTS })
  if (i.total_impact) factors.push({ code: 'total-impact', points: TOTAL_IMPACT_POINTS })
  const c = Math.max(0, Math.min(3, Math.trunc(i.criticality ?? 0)))
  if (c > 0) factors.push({ code: 'critical-path', points: c * CRITICALITY_POINTS })
  factors.sort((a, b) => b.points - a.points)
  return { score: Math.min(100, factors.reduce((s, f) => s + f.points, 0)), factors }
}
