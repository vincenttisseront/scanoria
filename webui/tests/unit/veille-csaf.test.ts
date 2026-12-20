// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.4 (W6, docs/VEILLE.md) : version comparée aux déclarations des éditeurs
// (sans époque ni « v »), déclarations « non affecté » d'une ligne d'export
// (dédupliquées, nom complet et nom seul, purl affiché), motif d'une demande
// d'exception d'après l'éditeur, SQL du type de purl et du rapprochement.

import { describe, expect, it } from 'vitest'
import { csafStatements, CSAF_JUSTIFICATIONS } from '../../server/intel/advisories'
import { purlTypeSql, vendorMatchSql, vendorNotAffectedSql, vexVersionSql } from '../../server/veille/csaf'
import { vendorReason } from '../../server/veille/csaf-request'
import { ECOSYSTEM_TO_PURL, OS_PURL_TYPES, purlType, vexVersion } from '#shared/veille'

describe('vexVersion', () => {
  it('retire l’époque et le « v » initial devant un chiffre', () => {
    expect(vexVersion('1:3.0.7-27.el9')).toBe('3.0.7-27.el9')
    expect(vexVersion('12:1.0')).toBe('1.0')
    expect(vexVersion('v1.4.0')).toBe('1.4.0')
    expect(vexVersion(' 2.0.0 ')).toBe('2.0.0')
  })
  it('blancs de tête et de fin retirés comme en SQL (tabulation, saut de ligne)', () => {
    expect(vexVersion('1.0\t')).toBe('1.0')
    expect(vexVersion('\n2.1')).toBe('2.1')
  })
  it('garde un « v » qui ne précède pas un chiffre, refuse le vide, les espaces et les non-chaînes', () => {
    expect(vexVersion('vendor-1')).toBe('vendor-1')
    expect(vexVersion('')).toBeNull()
    expect(vexVersion('1:')).toBeNull()
    expect(vexVersion('1.0 beta')).toBeNull()
    expect(vexVersion('x'.repeat(129))).toBeNull()
    expect(vexVersion(42)).toBeNull()
    expect(vexVersion(null)).toBeNull()
  })
})

describe('csafStatements', () => {
  const url = 'https://a.exemple.test/csaf/2026/ea-1.json'
  it('normalise nom et version, déduplique, garde la justification et le purl d’origine', () => {
    expect(csafStatements({ url, na: [
      { c: 'CVE-2026-1001', t: 'npm', ns: '@Exemple', n: 'Lib', v: 'v1.2.3', j: 'component_not_present' },
      { c: 'CVE-2026-1001', t: 'npm', ns: '@exemple', n: 'lib', v: '1.2.3', j: null },
      { c: 'CVE-2026-1001', t: 'rpm', ns: null, n: 'openssl', v: '1:3.0.7' },
    ] })).toEqual([
      { url, vuln_id: 'CVE-2026-1001', ptype: 'npm', full_name: '@exemple/lib', name: 'lib', version: '1.2.3',
        justification: 'component_not_present', purl: 'pkg:npm/@Exemple/Lib@v1.2.3' },
      { url, vuln_id: 'CVE-2026-1001', ptype: 'rpm', full_name: 'openssl', name: 'openssl', version: '3.0.7',
        justification: null, purl: 'pkg:rpm/openssl@1:3.0.7' },
    ])
  })
  it('écarte une version illisible et un nom trop long', () => {
    expect(csafStatements({ url, na: [
      { c: 'CVE-2026-1', t: 'npm', n: 'a', v: '1:' },
      { c: 'CVE-2026-1', t: 'golang', ns: 'x'.repeat(300), n: 'y'.repeat(200), v: '1' },
    ] })).toEqual([])
  })
})

describe('vendorReason', () => {
  const s = { publisher: 'Éditeur A', doc_id: 'EA-1', purl: 'pkg:npm/lib@1.0.0', url: 'https://a.exemple.test/ea-1.json' }
  it('cite l’éditeur, le document, le produit, la justification et l’adresse', () => {
    expect(vendorReason({ ...s, justification: 'vulnerable_code_not_in_execute_path' })).toBe(
      '[vulnerable_code_not_in_execute_path] Déclaration « non affecté » de l’éditeur Éditeur A (EA-1) pour pkg:npm/lib@1.0.0 (code vulnérable jamais exécuté) : https://a.exemple.test/ea-1.json')
    expect(vendorReason({ ...s, justification: null })).toBe(
      'Déclaration « non affecté » de l’éditeur Éditeur A (EA-1) pour pkg:npm/lib@1.0.0 : https://a.exemple.test/ea-1.json')
  })
  it('a un texte pour chaque justification CSAF et reste sous 2000 caractères', () => {
    for (const j of CSAF_JUSTIFICATIONS) expect(vendorReason({ ...s, justification: j })).toMatch(new RegExp(`^\\[${j}\\] .+ \\(.+\\) : `))
    expect(vendorReason({ ...s, purl: `pkg:npm/${'x'.repeat(3000)}`, justification: null })).toHaveLength(2000)
  })
})

describe('purlType', () => {
  it('ne lit que les écosystèmes de la table, jamais les propriétés d’objet', () => {
    expect(purlType('constructor')).toBe('constructor')
    expect(purlType('__proto__')).toBeNull()
    expect(purlType('hasOwnProperty')).toBe('hasownproperty')
    expect(purlType('PyPI')).toBe('pypi')
  })
})

describe('SQL du rapprochement', () => {
  it('purlTypeSql reprend la table des écosystèmes', () => {
    const sql = purlTypeSql(`f.package->>'ecosystem'`)
    for (const [k, t] of Object.entries(ECOSYSTEM_TO_PURL)) expect(sql).toContain(`WHEN '${k}' THEN '${t}'`)
    expect(sql).toContain(`lower(btrim(f.package->>'ecosystem'))`)
  })
  it('vendorMatchSql : jamais un paquet malveillant, types de système par nom seul', () => {
    const sql = vendorMatchSql('g', 'n')
    expect(sql.startsWith('NOT g.malicious')).toBe(true)
    for (const t of OS_PURL_TYPES) expect(sql).toContain(`'${t}'`)
    expect(sql).toContain(vexVersionSql(`g.package->>'version'`))
    expect(vexVersionSql('x')).toContain(`'^\\s+|\\s+$', '', 'g'`)
    expect(vendorNotAffectedSql('h')).toContain('FROM csaf_not_affected na WHERE NOT h.malicious')
  })
})
