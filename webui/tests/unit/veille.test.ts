// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.0 (W1, W8, W15, docs/VEILLE.md) : fonctions pures de la veille. Cycle
// d'une version (préfixe à un séparateur, « v » initial, plus long d'abord),
// état d'un cycle (hors support, bientôt, date absente), résultats de fin de
// vie (un par produit et cycle, empreinte stable, gravités, catégorie qui ne
// bloque pas), purl de base, paquets touchés par les avis OSV.

import { describe, expect, it } from 'vitest'
import { buildEolFindings, eolState, releaseFor, EOL_MODULE, type EolProduct, type EolRelease } from '../../server/findings/eol'
import { basePurl } from '../../server/sbom/ingest'
import { eolBasePurls } from '../../server/intel/veille'
import { touchedPackages } from '../../server/scans/targeted'
import { familyOf } from '../../server/gates/evaluate'

const rel = (cycle: string, eol_from: string | null, is_eol: boolean | null = null, latest: string | null = null): EolRelease =>
  ({ cycle, label: cycle, eol_from, is_eol, is_maintained: null, lts: false, latest })

describe('fins de vie : cycle d’une version', () => {
  const releases = [rel('1', null), rel('10', null), rel('4.2', null), rel('4', null), rel('v5', null)]
  it('cycle le plus précis qui préfixe la version à un séparateur', () => {
    expect(releaseFor(releases, '4.2.11')?.cycle).toBe('4.2')
    expect(releaseFor(releases, '4.1.0')?.cycle).toBe('4')
    expect(releaseFor(releases, '10.0.1')?.cycle).toBe('10')
    expect(releaseFor(releases, '1.9')?.cycle).toBe('1')
    expect(releaseFor(releases, '4.2')?.cycle).toBe('4.2')
    expect(releaseFor(releases, '4.2-rc1')?.cycle).toBe('4.2')
  })
  it('« v » initial ignoré, jamais un préfixe sans séparateur', () => {
    expect(releaseFor(releases, 'v4.2.0')?.cycle).toBe('4.2')
    expect(releaseFor(releases, '5.1')?.cycle).toBe('v5')
    expect(releaseFor(releases, '42.0')).toBeNull()
    expect(releaseFor(releases, null)).toBeNull()
    expect(releaseFor(releases, '  ')).toBeNull()
  })
})

describe('fins de vie : état d’un cycle', () => {
  it('hors support si la source le dit ou si la date est passée', () => {
    expect(eolState(rel('1', '2026-01-01'), '2026-12-12')).toEqual({ state: 'eol', days: -345 })
    expect(eolState(rel('1', '2026-12-12'), '2026-12-12')).toEqual({ state: 'eol', days: 0 })
    expect(eolState(rel('1', null, true), '2026-12-12')).toEqual({ state: 'eol', days: null })
  })
  it('bientôt à moins de 90 jours, rien au-delà ni sans date', () => {
    expect(eolState(rel('1', '2027-03-12'), '2026-12-12')).toEqual({ state: 'soon', days: 90 })
    expect(eolState(rel('1', '2027-03-13'), '2026-12-12')).toBeNull()
    expect(eolState(rel('1', null), '2026-12-12')).toBeNull()
    expect(eolState(rel('1', null, false), '2026-12-12')).toBeNull()
  })
})

describe('fins de vie : résultats', () => {
  const products: EolProduct[] = [
    { product: 'django', label: 'Django', purls: ['pkg:pypi/django'], releases: [rel('3.2', '2024-04-01', true, '3.2.25'), rel('4.2', '2026-04-30'), rel('5.2', '2099-01-01')] },
    { product: 'spring-framework', label: 'Spring Framework', purls: ['pkg:maven/org.springframework/spring-core', 'pkg:maven/org.springframework/spring-beans'], releases: [rel('5.3', '2027-01-31')] },
  ]
  const comp = (purl: string, name: string, version: string | null, paths: string[] = ['requirements.txt']) => ({ purl, ecosystem: purl.slice(4, purl.indexOf('/')), name, version, paths })
  const out = buildEolFindings(products, [
    comp('pkg:pypi/django@3.2.20', 'django', '3.2.20'),
    comp('pkg:pypi/Django@5.2.1', 'django', '5.2.1'),
    comp('pkg:maven/org.springframework/spring-core@5.3.30', 'org.springframework:spring-core', '5.3.30', ['pom.xml']),
    comp('pkg:maven/org.springframework/spring-beans@5.3.30?type=jar', 'org.springframework:spring-beans', '5.3.30', ['pom.xml']),
    comp('pkg:npm/express@4.18.2', 'express', '4.18.2'),
    comp('pkg:pypi/django', 'django', null),
  ], '2026-12-12')

  it('un résultat par produit et par cycle hors support ou bientôt', () => {
    expect(out.map(f => [f.ruleId, f.severity, f.nativeSeverity])).toEqual([
      ['scanoria/eol/django', 'medium', 'end-of-life'],
      ['scanoria/eol/spring-framework', 'low', 'end-of-life-soon'],
    ])
  })
  it('outil synthétique, catégorie qui ne bloque jamais le gate', () => {
    for (const f of out) {
      expect(f.tool).toBe(EOL_MODULE)
      expect(f.category).toBe('vuln-management')
      expect(familyOf({ category: f.category, malicious: f.malicious, secret_type: f.secretType })).toBe('other')
      expect(f.fingerprint).toMatch(/^[0-9a-f]{64}$/)
    }
  })
  it('composants regroupés, cités dans le message, premier comme paquet', () => {
    const spring = out[1]!
    expect(spring.package).toEqual({ ecosystem: 'maven', name: 'org.springframework:spring-beans', version: '5.3.30', fixed: [] })
    expect(spring.path).toBe('pom.xml')
    expect(spring.message).toContain('Used by org.springframework:spring-beans@5.3.30, org.springframework:spring-core@5.3.30.')
    expect(spring.message).toContain('reaches end of support on 2027-01-31 (in 50 days)')
    expect(out[0]!.message).toContain('Latest release of this cycle: 3.2.25.')
    expect(out[0]!.title).toBe('End of life: Django 3.2')
  })
  it('empreinte stable d’une analyse à l’autre, distincte par cycle', () => {
    const again = buildEolFindings(products, [comp('pkg:pypi/django@3.2.25', 'django', '3.2.25', ['poetry.lock'])], '2027-06-01')
    expect(again[0]!.fingerprint).toBe(out[0]!.fingerprint)
    const other = buildEolFindings(products, [comp('pkg:pypi/django@4.2.1', 'django', '4.2.1')], '2026-12-12')
    expect(other[0]!.ruleId).toBe('scanoria/eol/django')
    expect(other[0]!.fingerprint).not.toBe(out[0]!.fingerprint)
  })
  it('aucun produit connu : aucun résultat', () => {
    expect(buildEolFindings([], [comp('pkg:pypi/django@3.2.20', 'django', '3.2.20')], '2026-12-12')).toEqual([])
  })
})

describe('purl de base', () => {
  it('sans version, qualificatifs ni sous-chemin, en minuscules', () => {
    expect(basePurl('pkg:npm/%40angular/core@17.3.0?arch=x#lib')).toBe('pkg:npm/%40angular/core')
    expect(basePurl('pkg:npm/@angular/core@17.3.0')).toBe('pkg:npm/%40angular/core')
    expect(basePurl('pkg:nuget/Microsoft.NETCore.App@8.0.1')).toBe('pkg:nuget/microsoft.netcore.app')
    expect(basePurl('pkg:pypi/Django_Rest.Framework@3')).toBe('pkg:pypi/django-rest-framework')
    expect(basePurl('pas un purl')).toBeNull()
  })
  it('purls d’endoflife.date dédupliqués et triés', () => {
    expect(eolBasePurls(['pkg:pypi/Django', 'pkg:pypi/django', 'pkg:github/django/django', 'x'])).toEqual(['pkg:github/django/django', 'pkg:pypi/django'])
  })
})

describe('re-corrélation ciblée : paquets touchés', () => {
  it('écosystèmes OSV ramenés au type de purl, noms comparables, sans doublon', () => {
    expect(touchedPackages([
      { ecosystem: 'npm', packages: ['Lodash', 'lodash', '@scope/x'] },
      { ecosystem: 'PyPI', packages: ['Django_Rest.Framework'] },
      { ecosystem: 'Maven', packages: ['org.example:lib'] },
      { ecosystem: 'Inconnu', packages: ['x'] },
    ])).toEqual({ types: ['npm', 'npm', 'pypi', 'maven'], names: ['lodash', '@scope/x', 'django-rest-framework', 'org.example:lib'] })
  })
})
