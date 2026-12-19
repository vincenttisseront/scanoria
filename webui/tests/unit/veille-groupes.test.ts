// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W12, W13, W17, W20, docs/VEILLE.md) : fonctions pures partagées.
// Raisons d'une alerte immédiate (malveillant toujours, retiré jamais,
// exploitée avant outillé), raisons nouvelles ; identifiant canonique
// (CVE > GHSA > EUVD > CERTFR > MAL) ; regroupement par alias transitif, sans la
// casse, forme d'origine gardée ; cibles suivies (composant exact, éditeur par
// préfixe, écosystème facultatif) ; sources qui couvrent un type de purl.

import { describe, expect, it } from 'vitest'
import {
  alertReasons, canonicalId, coveringSources, groupByAliases, newReasons, normalizeId, osvPurlType,
  purlType, sourceTypes, watchMatches, watchName,
} from '../../shared/veille'

describe('alerte immédiate : raisons', () => {
  it('malveillant toujours, retiré jamais, exploitée avant outillé', () => {
    expect(alertReasons({ malicious: true, exploited: false, maturity: null })).toEqual(['malicious'])
    expect(alertReasons({ malicious: true, exploited: true, maturity: 3, withdrawn: true })).toEqual(['malicious', 'exploited'])
    expect(alertReasons({ malicious: false, exploited: true, maturity: 3, withdrawn: true })).toEqual([])
    expect(alertReasons({ malicious: false, exploited: true, maturity: 3 })).toEqual(['exploited'])
    expect(alertReasons({ malicious: false, exploited: false, maturity: 2 })).toEqual(['weaponized'])
    expect(alertReasons({ malicious: false, exploited: false, maturity: 1 })).toEqual([])
    expect(alertReasons({ malicious: false, exploited: false, maturity: null })).toEqual([])
  })

  it('raisons nouvelles dans l’ordre fixe, inconnues ignorées', () => {
    expect(newReasons(['weaponized', 'malicious'], [])).toEqual(['malicious', 'weaponized'])
    expect(newReasons(['exploited'], ['weaponized'])).toEqual(['exploited'])
    expect(newReasons(['exploited'], ['exploited'])).toEqual([])
    expect(newReasons(['autre'], [])).toEqual([])
  })
})

describe('identifiants d’avis', () => {
  it('canonique : CVE, puis GHSA, EUVD, CERTFR, MAL, puis le reste', () => {
    expect(canonicalId(['MAL-2026-1', 'GHSA-aaaa-bbbb-cccc', 'EUVD-2026-5'])).toBe('GHSA-aaaa-bbbb-cccc')
    expect(canonicalId(['EUVD-2026-5', 'CVE-2026-0002', 'CVE-2026-0001'])).toBe('CVE-2026-0001')
    expect(canonicalId(['CERTFR-2026-ALE-001', 'PYSEC-2026-1'])).toBe('CERTFR-2026-ALE-001')
    expect(canonicalId(['OSV-2026-1'])).toBe('OSV-2026-1')
    expect(canonicalId(['', ' bad id'])).toBeNull()
  })

  it('normalisé sans changer la casse, refusé si invalide', () => {
    expect(normalizeId(' GHSA-aaaa-bbbb-cccc ')).toBe('GHSA-aaaa-bbbb-cccc')
    expect(normalizeId('ghsa-aaaa-bbbb-cccc')).toBe('ghsa-aaaa-bbbb-cccc')
    expect(normalizeId('a b')).toBeNull()
    expect(normalizeId(42)).toBeNull()
  })

  it('regroupement transitif par alias, sans la casse, forme d’origine gardée', () => {
    const items = [
      { n: 1, ids: ['GHSA-aaaa-bbbb-cccc'] },
      { n: 2, ids: ['CVE-2026-0001', 'ghsa-AAAA-bbbb-cccc'] },
      { n: 3, ids: ['EUVD-2026-9', 'CVE-2026-0001'] },
      { n: 4, ids: ['MAL-2026-7'] },
      { n: 5, ids: ['pas un id'] },
    ]
    const groups = groupByAliases(items, i => i.ids)
    expect(groups.map(g => [g.key, g.ids, g.items.map(i => i.n)])).toEqual([
      ['CVE-2026-0001', ['CVE-2026-0001', 'GHSA-aaaa-bbbb-cccc', 'EUVD-2026-9'], [1, 2, 3]],
      ['MAL-2026-7', ['MAL-2026-7'], [4]],
    ])
  })

  it('deux groupes reliés après coup fusionnent', () => {
    const groups = groupByAliases([['A-1'], ['B-1'], ['C-1', 'B-1'], ['C-1', 'A-1']], i => i)
    expect(groups).toHaveLength(1)
    expect(groups[0]!.ids).toEqual(['A-1', 'B-1', 'C-1'])
    expect(groups[0]!.items).toHaveLength(4)
  })
})

describe('composants suivis', () => {
  it('écosystème ramené au type de purl, nom en minuscules', () => {
    expect(purlType('PyPI')).toBe('pypi')
    expect(purlType('crates.io')).toBe('cargo')
    expect(purlType('Debian')).toBe('deb')
    expect(purlType('maven')).toBe('maven')
    expect(purlType('')).toBeNull()
    expect(purlType('pas valide !')).toBeNull()
    expect(purlType(null)).toBeNull()
    expect(watchName('Org.Apache.Logging:Log4j-Core')).toBe('org.apache.logging/log4j-core')
    expect(watchName('a b')).toBeNull()
    expect(watchName(undefined)).toBeNull()
  })

  it('composant exact, éditeur par préfixe, écosystème facultatif', () => {
    const lodash = { kind: 'component' as const, ecosystem: 'npm', name: 'lodash' }
    expect(watchMatches(lodash, 'npm', 'Lodash')).toBe(true)
    expect(watchMatches(lodash, 'pypi', 'lodash')).toBe(false)
    expect(watchMatches(lodash, null, 'lodash')).toBe(true)
    expect(watchMatches(lodash, 'npm', 'lodash.merge')).toBe(false)
    const apache = { kind: 'vendor' as const, ecosystem: null, name: 'org.apache.logging' }
    expect(watchMatches(apache, 'Maven', 'org.apache.logging:log4j-core')).toBe(true)
    expect(watchMatches(apache, 'maven', 'org.apache.logging')).toBe(false)
    expect(watchMatches(apache, 'maven', 'org.apache.loggingx/a')).toBe(false)
    expect(watchMatches(apache, 'maven', '')).toBe(false)
  })
})

describe('couverture de veille', () => {
  it('OSV : écosystèmes téléchargés, versions de distribution ignorées', () => {
    expect(osvPurlType('PyPI')).toBe('pypi')
    expect(osvPurlType('Debian:12')).toBe('deb')
    expect(osvPurlType('Alpine:v3.19')).toBe('apk')
    expect(osvPurlType('Inconnu')).toBeNull()
    const types = sourceTypes(['osv'], ['npm', 'Debian:12', 'Inconnu'])
    expect([...types.get('osv')!].sort((a, b) => a.localeCompare(b))).toEqual(['deb', 'npm'])
  })

  it('sources qui couvrent un type, dans l’ordre fixe', () => {
    const types = sourceTypes(['grype', 'osv', 'trivy'], ['npm'])
    expect(coveringSources('npm', types)).toEqual(['osv', 'trivy', 'grype'])
    expect(coveringSources('deb', types)).toEqual(['trivy', 'grype'])
    expect(coveringSources('github', types)).toEqual(['grype'])
    expect(coveringSources('hackage', types)).toEqual([])
    expect(coveringSources('npm', sourceTypes([], ['npm']))).toEqual([])
  })
})
