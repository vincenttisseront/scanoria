// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.8 : paquets obsolètes. Comparaison des versions (retard majeur, mineur,
// correctif ; préversions et formes inconnues ignorées), résultats
// scanoria-outdated (gravités, dépendances directes seulement pour le retard,
// empreintes stables d'une version à l'autre), paramètres de la demande au
// helper et lecture de sa sortie.

import { describe, expect, it } from 'vitest'
import { buildOutdatedFindings, lagOf, versionParts, type OutdatedComponent } from '../../server/findings/outdated'
import { MAX_LATEST, latestFromOutput, requestParams } from '../../server/sbom/dates'

const comp = (purl: string, over: Partial<OutdatedComponent> = {}): OutdatedComponent => {
  const m = /^pkg:([^/]+)\/(.+)@(.+)$/.exec(purl)!
  return { purl, ecosystem: m[1]!, name: decodeURIComponent(m[2]!), version: m[3]!, paths: ['package-lock.json'], direct: true, latest_version: null, latest_at: null, signals: {}, ...over }
}

describe('versions', () => {
  it('parties numériques ; préversions et formes inconnues refusées', () => {
    expect(versionParts('v1.2.3')).toEqual([1, 2, 3])
    expect(versionParts('4.2')).toEqual([4, 2, 0])
    expect(versionParts('33.4.0-jre')).toEqual([33, 4, 0])
    expect(versionParts('5.0.0.RELEASE')).toEqual([5, 0, 0])
    for (const v of ['2.0.0-beta.1', '1.0rc1', '3.0.0-SNAPSHOT', '1.0a2', '5.0.0-M1', 'latest', '', null]) expect(versionParts(v)).toBeNull()
  })

  it('retard majeur, mineur, correctif ; à jour ou en avance : rien', () => {
    expect(lagOf('1.9.9', '2.0.0')).toBe('major')
    expect(lagOf('0.3.1', '0.4.0')).toBe('major')
    expect(lagOf('2.1.0', '2.3.0')).toBe('minor')
    expect(lagOf('2.3.0', '2.3.4')).toBe('patch')
    expect(lagOf('2.3.4', '2.3.4')).toBeNull()
    expect(lagOf('3.0.0', '2.9.0')).toBeNull()
    expect(lagOf('v1.2.0', 'v1.4.0')).toBe('minor')
    expect(lagOf('1.0.0-rc.1', '2.0.0')).toBeNull()
    expect(lagOf('1.0.0', null)).toBeNull()
  })
})

describe('résultats scanoria-outdated', () => {
  it('gravités et règles ; jamais un simple correctif ; dépendance indirecte : signaux seulement', () => {
    const f = buildOutdatedFindings([
      comp('pkg:npm/vieux@1.2.0', { latest_version: '3.0.0', latest_at: '2026-11-02T10:00:00Z' }),
      comp('pkg:npm/presque@2.1.0', { latest_version: '2.4.0' }),
      comp('pkg:npm/correctif@2.4.0', { latest_version: '2.4.5' }),
      comp('pkg:npm/indirect@1.0.0', { direct: false, latest_version: '9.0.0', signals: { deprecated: { message: 'use other' } } }),
      comp('pkg:pypi/retire@1.0.0', { signals: { yanked: { reason: 'broken build' } } }),
      comp('pkg:npm/archive@1.0.0', { signals: { archived: { source: 'github' } } }),
      comp('pkg:npm/repris@1.0.0', { signals: { publisher_changed: { from: 'a', to: 'b' } } }),
    ])
    expect(f.map(x => [x.ruleId, x.package!.name, x.severity, x.nativeSeverity])).toEqual([
      ['scanoria/archived', 'archive', 'low', 'archived'],
      ['scanoria/deprecated', 'indirect', 'low', 'deprecated'],
      ['scanoria/outdated', 'presque', 'info', 'minor-behind'],
      ['scanoria/outdated', 'vieux', 'low', 'major-behind'],
      ['scanoria/yanked', 'retire', 'medium', 'yanked'],
    ])
    const vieux = f.find(x => x.package!.name === 'vieux')!
    expect(vieux).toMatchObject({ tool: 'scanoria-outdated', category: 'vuln-management', path: 'package-lock.json', cwe: ['CWE-1104'], malicious: false })
    expect(vieux.title).toBe('Outdated dependency: vieux@1.2.0, latest 3.0.0')
    expect(vieux.message).toContain('published 2026-11-02')
    expect(f.find(x => x.ruleId === 'scanoria/deprecated')!.message).toContain('"use other"')
    expect(f.find(x => x.ruleId === 'scanoria/yanked')!.message).toContain('Reason given: broken build.')
  })

  it('empreinte du retard stable quand la version change ; version retirée propre à la version', () => {
    const a = buildOutdatedFindings([comp('pkg:npm/vieux@1.2.0', { latest_version: '3.0.0' }), comp('pkg:npm/r@1.0.0', { signals: { yanked: {} } })])
    const b = buildOutdatedFindings([comp('pkg:npm/vieux@2.0.0', { latest_version: '3.1.0' }), comp('pkg:npm/r@1.0.1', { signals: { yanked: {} } })])
    const fp = (l: typeof a, rule: string) => l.find(x => x.ruleId === rule)!.fingerprint
    expect(fp(a, 'scanoria/outdated')).toBe(fp(b, 'scanoria/outdated'))
    expect(fp(a, 'scanoria/yanked')).not.toBe(fp(b, 'scanoria/yanked'))
  })

  it('même paquet en deux versions : un seul résultat, le plus grand retard', () => {
    const f = buildOutdatedFindings([
      comp('pkg:npm/double@2.5.0', { latest_version: '2.9.0' }),
      comp('pkg:npm/double@1.0.0', { latest_version: '2.9.0' }),
    ])
    expect(f).toHaveLength(1)
    expect(f[0]).toMatchObject({ nativeSeverity: 'major-behind', package: { version: '1.0.0' } })
  })

  it('SBOM sans dépendances directes connues : retard majeur seulement, pour tous', () => {
    const f = buildOutdatedFindings([
      comp('pkg:npm/a@1.0.0', { direct: null, latest_version: '2.0.0' }),
      comp('pkg:npm/b@1.0.0', { direct: null, latest_version: '1.5.0' }),
    ])
    expect(f.map(x => x.package!.name)).toEqual(['a'])
  })

  it('1.4.6 : dépendances directes connues par écosystème (npm marqué, PyPI inconnu)', () => {
    const f = buildOutdatedFindings([
      comp('pkg:npm/direct@1.0.0', { direct: true, latest_version: '2.0.0' }),
      comp('pkg:npm/indirect@1.0.0', { direct: false, latest_version: '3.0.0' }),
      comp('pkg:pypi/django@4.0.0', { direct: null, latest_version: '5.0.0' }),
      comp('pkg:pypi/six@1.0.0', { direct: null, latest_version: '1.5.0' }),
    ])
    expect(f.map(x => x.package!.name).sort()).toEqual(['direct', 'django'])
  })

  it('signaux hostiles ignorés', () => {
    expect(buildOutdatedFindings([comp('pkg:npm/x@1.0.0', { signals: { evil: {} } as never, latest_version: '<b>2</b>' })])).toEqual([])
  })
})

describe('demande au helper', () => {
  it('latest = purl voulus en tête du lot, au plus MAX_LATEST', () => {
    expect(requestParams(['a', 'b', 'c'], new Set(['a', 'b']))).toEqual({ purls: ['a', 'b', 'c'], signals: true, latest: 2 })
    expect(requestParams(['a', 'b'], new Set(['b']))).toEqual({ purls: ['a', 'b'], signals: true })
    const many = Array.from({ length: MAX_LATEST + 10 }, (_, i) => `p${i}`)
    expect(requestParams(many, new Set(many)).latest).toBe(MAX_LATEST)
  })

  it('sortie : versions et dates valides seulement', () => {
    const m = latestFromOutput({ latest: {
      'pkg:npm/a@1': { version: '2.0.0', published: '2026-12-01T00:00:00Z' },
      'pkg:npm/b@1': { version: '2.0.0', published: '2026-02-30T00:00:00Z' },
      'pkg:npm/c@1': null,
      'pkg:npm/d@1': { version: '<script>' },
      'pas-un-purl': { version: '1.0.0' },
    } })
    expect([...m]).toEqual([
      ['pkg:npm/a@1', { version: '2.0.0', published: '2026-12-01T00:00:00Z' }],
      ['pkg:npm/b@1', { version: '2.0.0', published: null }],
      ['pkg:npm/c@1', null],
    ])
    expect(latestFromOutput({ latest: [] }).size).toBe(0)
    expect(latestFromOutput(null).size).toBe(0)
  })
})
