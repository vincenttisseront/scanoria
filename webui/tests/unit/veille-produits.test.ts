// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.3 (W3, W5, W16, docs/VEILLE.md) : CPE des SBOM (lecture, échappements,
// rejets), correspondance de version avec les critères du NVD, gravité,
// résultats scanoria-nvd, raison de gate « cpe-match » (informative tant que
// non confirmée), rapprochement du CERT-FR par le nom, propositions de
// produits hors SBOM, lien d'un avis CERT-FR, couverture « generic-cpe ».

import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { componentCpes, cpeKeys, parseCpe } from '../../server/sbom/cpe'
import { parseSbom } from '../../server/sbom/ingest'
import { buildNvdFindings, NVD_MODULE, severityOf, versionMatches, type CpeMatch, type NvdSubject } from '../../server/findings/nvd'
import { computeVerdict, type GateFinding } from '../../server/gates/evaluate'
import { applianceSuggestions, certfrMatches, containsTokens, leadingVersion, nameTokens, productNeedles, projectSuggestions } from '../../server/veille/products'
import { certfrUrl } from '#shared/certfr'
import { CPE_TYPE, coveringSources, sourceTypes } from '#shared/veille'
import { GateRules, VerdictDetails } from '#shared/analysis'

const match = (p: Partial<CpeMatch> = {}): CpeMatch => ({
  vuln_id: 'CVE-2026-2001', vendor: 'exemple', product: 'serveur', version: null,
  start_incl: null, start_excl: null, end_incl: null, end_excl: null, cvss: 9.8, ...p,
})
const subject = (p: Partial<NvdSubject> = {}): NvdSubject => ({
  kind: 'component', ecosystem: 'generic', name: 'serveur', version: '2.4.1', keys: [{ vendor: 'exemple', product: 'serveur' }],
  path: 'opt/serveur/bin/serveur', label: 'serveur', ...p,
})

describe('CPE des composants', () => {
  it('lit éditeur, produit et version, lève les échappements, met en minuscules', () => {
    expect(parseCpe('cpe:2.3:a:Exemple:Serveur_Web:2.4.1:*:*:*:*:*:*:*')).toEqual({ part: 'a', vendor: 'exemple', product: 'serveur_web', version: '2.4.1' })
    expect(parseCpe('cpe:2.3:a:nodejs:node.js:22.1.0:*:*:*:*:*:*:*')?.product).toBe('node.js')
    expect(parseCpe(String.raw`cpe:2.3:a:exemple:a\:b:1.0:*:*:*:*:*:*:*`)?.product).toBe('a:b')
    expect(parseCpe('cpe:2.3:o:exemple:os:*:*:*:*:*:*:*:*')?.version).toBeNull()
  })

  it('refuse les CPE incomplets, génériques ou d’une autre forme', () => {
    for (const bad of ['cpe:2.3:a:exemple:serveur', 'cpe:/a:exemple:serveur:1.0', 'cpe:2.3:x:exemple:serveur:1:*:*:*:*:*:*:*',
      'cpe:2.3:a:*:serveur:1:*:*:*:*:*:*:*', 'cpe:2.3:a:exemple:-:1:*:*:*:*:*:*:*', 'cpe:2.3:a:ex emple:s:1:*:*:*:*:*:*:*', `cpe:2.3:a:${'v'.repeat(600)}:p:1:*:*:*:*:*:*:*`]) {
      expect(parseCpe(bad)).toBeNull()
    }
  })

  it('champ cpe puis propriétés syft:cpe23, sans doublon, au plus cinq', () => {
    const props = Array.from({ length: 8 }, (_, i) => ({ name: 'syft:cpe23', value: `cpe:2.3:a:exemple:p${i}:1:*:*:*:*:*:*:*` }))
    const c = { cpe: 'cpe:2.3:a:exemple:p0:1:*:*:*:*:*:*:*', properties: [{ name: 'syft:cpe23', value: 'pas un cpe' }, ...props] }
    expect(componentCpes(c)).toEqual(['cpe:2.3:a:exemple:p0:1:*:*:*:*:*:*:*', ...[1, 2, 3, 4].map(i => `cpe:2.3:a:exemple:p${i}:1:*:*:*:*:*:*:*`)])
    expect(cpeKeys(['cpe:2.3:a:exemple:p0:1:*:*:*:*:*:*:*', 'cpe:2.3:a:exemple:p0:2:*:*:*:*:*:*:*', 'nul'])).toEqual([{ vendor: 'exemple', product: 'p0' }])
  })

  it('SBOM : CPE gardés pour « generic » et les composants sans purl, ignorés ailleurs', () => {
    const cpe = 'cpe:2.3:a:exemple:serveur:2.4.1:*:*:*:*:*:*:*'
    const { components, coverage } = parseSbom({
      bomFormat: 'CycloneDX', specVersion: '1.6',
      components: [
        { type: 'library', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', cpe: 'cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*' },
        { type: 'application', name: 'serveur', version: '2.4.1', purl: 'pkg:generic/serveur@2.4.1', cpe },
        { type: 'application', name: 'outil interne', version: '1.0', cpe: 'cpe:2.3:a:exemple:outil:1.0:*:*:*:*:*:*:*' },
        { type: 'file', name: 'sans-rien' },
      ],
    })
    expect(components.map(c => [c.purl, c.ecosystem, c.cpes])).toEqual([
      ['pkg:generic/outil%20interne@1.0', 'generic', ['cpe:2.3:a:exemple:outil:1.0:*:*:*:*:*:*:*']],
      ['pkg:generic/serveur@2.4.1', 'generic', [cpe]],
      ['pkg:npm/lodash@4.17.21', 'npm', []],
    ])
    expect(coverage).toMatchObject({ components: 3, ignored_no_purl: 1, from_cpe: 1 })
    // Sans composant tiré d'un CPE : pas de champ from_cpe (couvertures existantes inchangées).
    expect(parseSbom({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [] }).coverage).not.toHaveProperty('from_cpe')
  })
})

describe('correspondance avec les critères du NVD', () => {
  it('version exacte, plages incluses ou exclues, toutes versions', () => {
    expect(versionMatches(match({ version: '2.4.1' }), '2.4.1')).toBe(true)
    expect(versionMatches(match({ version: '2.4.1' }), 'v2.4.1')).toBe(true)
    expect(versionMatches(match({ version: '2.4.1' }), '2.4.2')).toBe(false)
    expect(versionMatches(match({ start_incl: '2.0', end_excl: '2.4.2' }), '2.4.1')).toBe(true)
    expect(versionMatches(match({ start_incl: '2.0', end_excl: '2.4.1' }), '2.4.1')).toBe(false)
    expect(versionMatches(match({ end_incl: '2.4.1' }), '2.4.1')).toBe(true)
    expect(versionMatches(match({ start_excl: '2.4.1' }), '2.4.1')).toBe(false)
    expect(versionMatches(match({ start_incl: '3.0' }), '2.10')).toBe(false)
    expect(versionMatches(match({ end_excl: '2.10' }), '2.9')).toBe(true)
    expect(versionMatches(match(), '0.1')).toBe(true)
    // Version inconnue : jamais de correspondance (une estimation sans version serait du bruit).
    expect(versionMatches(match(), null)).toBe(false)
  })

  it('gravité d’après la note CVSS, inconnue : medium', () => {
    expect([9.8, 7, 4, 0.1, 0, null].map(severityOf)).toEqual(['critical', 'high', 'medium', 'low', 'info', 'medium'])
  })

  it('un résultat par CVE et par composant, empreinte stable, produit déclaré sans chemin', () => {
    const matches = [match(), match({ start_incl: '2.0', end_excl: '2.5' }), match({ vuln_id: 'CVE-2026-2002', version: '1.0', cvss: null }),
      match({ vuln_id: 'CVE-2026-2003', vendor: 'autre', cvss: 5 })]
    const product = subject({ kind: 'product', ecosystem: 'product', name: 'exemple/serveur', label: 'Serveur Exemple', path: null })
    const out = buildNvdFindings([subject(), product, subject({ version: null })], matches)
    expect(out.map(f => [f.ruleId, f.severity, f.path, f.package?.ecosystem])).toEqual([
      ['CVE-2026-2001', 'critical', null, 'product'],
      ['CVE-2026-2001', 'critical', 'opt/serveur/bin/serveur', 'generic'],
    ])
    expect(out[1]).toMatchObject({ tool: NVD_MODULE, category: 'sca', vulnIds: ['CVE-2026-2001'], nativeSeverity: 'cvss:9.8', malicious: false })
    expect(out[0]!.title).toContain('Serveur Exemple')
    expect(new Set(out.map(f => f.fingerprint)).size).toBe(2)
    expect(buildNvdFindings([subject()], matches)[0]!.fingerprint).toBe(out[1]!.fingerprint)
  })

  it('critères tronqués : version non vérifiée signalée, un critère vérifié l’emporte ; plus graves d’abord ; total compté', () => {
    expect(versionMatches(match({ unknown: true }), '0.0.1')).toBe(true)
    expect(versionMatches(match({ unknown: true }), null)).toBe(false)
    const stats = { total: 0 }
    const out = buildNvdFindings([subject()], [
      match({ vuln_id: 'CVE-2026-2010', unknown: true, cvss: 5 }),
      match({ vuln_id: 'CVE-2026-2011', unknown: true, cvss: 9.1 }),
      match({ vuln_id: 'CVE-2026-2011', version: '2.4.1', cvss: 9.1 }),
      match({ vuln_id: 'CVE-2026-2012', version: '9.9' }),
    ], stats)
    expect(stats.total).toBe(2)
    expect(out.map(f => [f.ruleId, f.severity])).toEqual([['CVE-2026-2011', 'critical'], ['CVE-2026-2010', 'medium']])
    expect(out[0]!.message).toContain('matches the vulnerable CPE exemple:serveur of CVE-2026-2011')
    expect(out[1]!.message).toContain('the version could not be checked')
    expect(out[1]!.message).toContain('confirm it before it counts in the quality gate')
  })
})

describe('gate : correspondance CPE à confirmer', () => {
  const gf = (p: Partial<GateFinding> = {}): GateFinding => ({
    id: randomUUID(), tool: NVD_MODULE, rule_id: 'CVE-2026-2001', category: 'sca', severity: 'critical', path: null,
    vuln_ids: ['CVE-2026-2001'], package_name: 'serveur', malicious: false, secret_type: null, status: 'new', status_until: null, is_new: true, ...p,
  })
  const run = (findings: GateFinding[]) => {
    const v = computeVerdict({
      gateId: randomUUID(), rules: GateRules.parse({}), modules: [{ module_id: 'osv-scanner', status: 'ok' }],
      findings, exceptions: [], coverage: null, today: '2026-12-12', evaluatedAt: '2026-12-12T10:00:00Z',
    })
    expect(VerdictDetails.safeParse(v).success).toBe(true)
    return v
  }

  it('non confirmée : informative, jamais bloquante, même critique', () => {
    const f = gf()
    const v = run([f])
    expect(v.verdict).toBe('passed')
    expect(v.reasons).toEqual([expect.objectContaining({ code: 'cpe-match', blocking: false, count: 1, severity: 'critical', finding_ids: [f.id] })])
    expect(v.counts.critical).toBe(0)
  })

  it('confirmée par une personne : comptée comme une vulnérabilité', () => {
    const v = run([gf({ status: 'confirmed' })])
    expect(v.verdict).toBe('failed')
    expect(v.reasons[0]).toMatchObject({ code: 'vuln', blocking: true })
  })

  it('faux positif : ni compté ni signalé', () => {
    expect(run([gf({ status: 'false-positive' })]).reasons).toEqual([])
  })
})

describe('CERT-FR et produits déclarés', () => {
  it('mots du nom, suite de mots, accents et ponctuation ignorés', () => {
    expect(nameTokens('Node.js versions 22.x antérieures à 22.4')).toEqual(['node', 'js', 'versions', '22', 'x', 'anterieures', 'a', '22', '4'])
    expect(containsTokens(nameTokens('Apache HTTP Server 2.4'), ['http', 'server'])).toBe(true)
    expect(containsTokens(nameTokens('Apache HTTP Server 2.4'), ['server', 'http'])).toBe(false)
    expect(containsTokens(['a'], [])).toBe(false)
  })

  it('rapprochement par le libellé ou le nom CPE ; noms trop courts écartés', () => {
    const pg = { label: 'PostgreSQL', product: 'postgresql' }
    expect(productNeedles(pg)).toEqual([['postgresql']])
    expect(certfrMatches(pg, [{ product: 'PostgreSQL versions 16.x antérieures à 16.6' }])).toBe(true)
    expect(certfrMatches(pg, [{ product: 'PostgreSQLite 1.0' }])).toBe(false)
    expect(certfrMatches({ label: 'Serveur HTTP', product: 'http_server' }, [{ vendor: 'Exemple', product: 'HTTP Server 2.4' }])).toBe(true)
    expect(productNeedles({ label: 'Go', product: 'go' })).toEqual([])
    expect(certfrMatches({ label: 'Go', product: 'go' }, [{ product: 'Go 1.22' }])).toBe(false)
  })

  it('propositions d’un projet : runtimes, CI, IaC, agents ; sans version ni doublon', () => {
    const s = projectSuggestions({
      languages: ['typescript', 'javascript', 'python', 'cobol'],
      ci: [{ kind: 'jenkins', path: 'Jenkinsfile' }, { kind: 'github-actions', path: '.github/workflows/ci.yml' }],
      iac: { terraform: true, kubernetes: false, helm: false, ansible: true },
    }, ['n8n', 'crewai'])
    expect(s.map(x => [x.vendor, x.product, x.suggested_from])).toEqual([
      ['nodejs', 'node.js', 'language:typescript'], ['python', 'python', 'language:python'], ['jenkins', 'jenkins', 'ci:jenkins'],
      ['hashicorp', 'terraform', 'iac:terraform'], ['redhat', 'ansible', 'iac:ansible'], ['n8n', 'n8n', 'agents:n8n'],
    ])
    expect(s.every(x => x.version === null)).toBe(true)
    expect(projectSuggestions(null, [])).toEqual([])
  })

  it('propositions de l’appliance : versions de PostgreSQL et Node.js, Ollama seulement avec le connecteur', () => {
    const s = applianceSuggestions({ postgres: '16.4 (Ubuntu 16.4-0ubuntu0.24.04.2)', node: '22.11.0', ai: false })
    expect(s.map(x => [x.product, x.version])).toEqual([['postgresql', '16.4'], ['node.js', '22.11.0'], ['nginx', null], ['podman', null]])
    expect(applianceSuggestions({ postgres: null, node: null, ai: true }).map(x => x.product)).toContain('ollama')
    expect(leadingVersion('v22.1.0')).toBe('22.1.0')
    expect(leadingVersion('inconnue')).toBeNull()
  })

  it('lien public d’un avis ou d’une alerte ; référence invalide refusée', () => {
    expect(certfrUrl('CERTFR-2026-AVI-0880')).toBe('https://cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-0880/')
    expect(certfrUrl('CERTFR-2026-ALE-012')).toBe('https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-012/')
    expect(certfrUrl('CERTFR-2026-AVI-0880/../x')).toBeNull()
  })
})

describe('couverture de veille : composants à CPE', () => {
  it('le NVD couvre le type generic-cpe, et lui seul', () => {
    const types = sourceTypes(['osv', 'nvd'], ['npm'])
    expect(coveringSources(CPE_TYPE, types)).toEqual(['nvd'])
    expect(coveringSources('generic', types)).toEqual([])
    expect(coveringSources('npm', types)).toEqual(['osv'])
  })
})
