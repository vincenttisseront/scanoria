// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.6 (Q2) : lecture bornée de la mesure et état d'un langage.

import { describe, expect, it } from 'vitest'
import { languageCoverage, parseMeasuredCoverage, readMeasured } from '../../shared/code-coverage'

describe('couverture mesurée', () => {
  it('écarte ce qui n’est pas lisible', () => {
    expect(parseMeasuredCoverage(null)).toBeNull()
    expect(parseMeasuredCoverage({ languages: [] })).toBeNull()
    expect(parseMeasuredCoverage({
      languages: {
        'go': { rules: 2, cwes: { 'CWE-89': 1, 'x': 3, 'CWE-22': -1 }, witness: { dir: 'a', found: { 'CWE-89': true, 'CWE-22': 'oui' } } },
        '<b>': { rules: 1 }, 'java': { rules: 0 }, 'php': 'x', 'c': { rules: 1, witness: { dir: 1, found: {} } },
      },
      unread_rules: 'x', witness: 'autre',
    })).toEqual({
      languages: { go: { rules: 2, cwes: { 'CWE-89': 1 }, witness: { dir: 'a', found: { 'CWE-89': true } } }, c: { rules: 1, cwes: {} } },
      unread_rules: 0, witness: 'failed',
    })
    expect(readMeasured({}, 'constructor')).toBeNull()
  })

  it('plusieurs types d’une même famille, plusieurs outils', () => {
    const a = parseMeasuredCoverage({ languages: { php: { rules: 3, cwes: { 'CWE-95': 1, 'CWE-98': 1 }, witness: { dir: '.', found: { 'CWE-95': true, 'CWE-98': false } } } }, witness: 'done' })!
    const b = parseMeasuredCoverage({ languages: { php: { rules: 1, cwes: { 'CWE-98': 1 } } }, witness: 'done' })!
    const c = languageCoverage({ language: 'php' }, [{ id: 'opengrep', languages: ['php'], measured: a }, { id: 'semgrep', languages: ['php'], measured: b }], ['x'])
    expect(c.flaws.code).toEqual({ rules: 3, witness: 'partial' })
    expect(c.witness).toEqual({ module: 'opengrep', dir: '.', found: 1, total: 2 })
    expect([c.files, c.suggested]).toEqual([null, []])
    expect(languageCoverage({ language: 'php' }, [{ id: 'opengrep', languages: 'any' }], []).covered).toBe(true)
  })
})
