// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.1 (W7, W14) : indice de menace calculé sans IA. Inconnu n'est jamais nul
// (null sans source), plafonné à 100, facteurs expliqués du plus lourd au plus
// léger, points EPSS arrondis comme en SQL (lookup.ts, threatSql).

import { describe, expect, it } from 'vitest'
import { epssPoints, threatIndex, MATURITY_POINTS } from '#shared/threat'
import { EXPLOIT_SOURCE_KEYS } from '../../server/intel/lookup'
import { watchSettingKey } from '../../server/intel/watch'

describe('indice de menace (W14)', () => {
  it('aucune source : null, jamais 0', () => {
    expect(threatIndex({ maturity: null, epss: null })).toBeNull()
    expect(threatIndex({ maturity: null, epss: null, automatable: true, criticality: 3 })).toBeNull()
  })

  it('source connue sans signal : 0 sans facteur', () => {
    expect(threatIndex({ maturity: 0, epss: null })).toEqual({ score: 0, factors: [] })
    expect(threatIndex({ maturity: null, epss: 0 })).toEqual({ score: 0, factors: [] })
  })

  it('maturité : 15 / 30 / 45 points selon le cran', () => {
    expect(MATURITY_POINTS).toEqual({ 0: 0, 1: 15, 2: 30, 3: 45 })
    expect(threatIndex({ maturity: 1, epss: null })).toEqual({ score: 15, factors: [{ code: 'poc', points: 15 }] })
    expect(threatIndex({ maturity: 2, epss: null })).toEqual({ score: 30, factors: [{ code: 'weaponized', points: 30 }] })
    expect(threatIndex({ maturity: 3, epss: null })).toEqual({ score: 45, factors: [{ code: 'exploited', points: 45 }] })
  })

  it('facteurs triés du plus lourd au plus léger, somme plafonnée à 100', () => {
    const t = threatIndex({ maturity: 1, epss: 0.9, automatable: true, total_impact: true, criticality: 2 })!
    expect(t.factors).toEqual([
      { code: 'epss', points: 27 }, { code: 'poc', points: 15 }, { code: 'automatable', points: 10 },
      { code: 'total-impact', points: 5 }, { code: 'critical-path', points: 10 },
    ].sort((a, b) => b.points - a.points))
    expect(t.score).toBe(67)
    const max = threatIndex({ maturity: 3, epss: 1, automatable: true, total_impact: true, criticality: 3 })!
    expect(max.factors.reduce((s, f) => s + f.points, 0)).toBe(105)
    expect(max.score).toBe(100)
  })

  it('valeurs hors bornes ramenées : maturité 0–3, criticité 0–3, EPSS 0–1', () => {
    expect(threatIndex({ maturity: 9, epss: 7, criticality: 9 })!.score).toBe(45 + 30 + 15)
    expect(threatIndex({ maturity: -1, epss: -2, criticality: -1 })).toEqual({ score: 0, factors: [] })
    expect(epssPoints(Number.NaN)).toBe(0)
    expect(epssPoints(undefined)).toBe(0)
  })

  it('points EPSS : arrondi de epss × 30 à 6 décimales, comme en SQL', () => {
    expect(epssPoints(0.0166667)).toBe(1) // 0.500001 → 1
    expect(epssPoints(0.016666)).toBe(0) // 0.49998 → 0
    expect(epssPoints(0.05)).toBe(2) // 1.5 → 2 (moitié arrondie vers le haut, comme round() de numeric)
    expect(epssPoints(0.42)).toBe(13)
    expect(epssPoints(1)).toBe(30)
  })

  it('sources d’exploits : mêmes clés d’import que les feeds W7', () => {
    expect([...EXPLOIT_SOURCE_KEYS]).toEqual((['exploitdb', 'metasploit-meta', 'nuclei-cves'] as const).map(watchSettingKey))
  })
})
