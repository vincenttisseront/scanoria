// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chantier D : lecture SARIF / CycloneDX, normalisation, empreintes stables
// (G19), gravités (G5) et masquage des secrets (F7). Les SARIF réels viennent
// des bancs d'essai des modules (modules/*/tests/recorded.sarif). Aucun motif
// de secret n'est écrit dans ce fichier : les valeurs sont générées au test.

import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { NOT_APPLICABLE, parseCycloneDx, parseSarif, MAX_RESULTS, type ParseContext } from '../../server/findings/parse'
import {
  cleanText, ecosystemFromPath, extractCwe, extractVulnIds, fingerprintOf, inferCategory, isVulnId, normalizePath,
  packageFromMessage, parsePurl, primaryVulnId,
} from '../../server/findings/normalize'
import { defaultSeverity, nativeKey, originSeverity, severityFromScore } from '../../server/findings/severity'
import { entropy, redact, redactText, secretShape } from '../../server/findings/redact'

const MODULES = fileURLToPath(new URL('../../../modules/', import.meta.url))
const recorded = (id: string) => JSON.parse(readFileSync(`${MODULES}${id}/tests/recorded.sarif`, 'utf8')) as unknown
const alnum = (n: number) => randomBytes(n * 2).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, n)
const b64url = (s: string) => Buffer.from(s).toString('base64url')
/** Jeton JWT factice, construit au test. */
const fakeJwt = () => `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url(`{"sub":"${alnum(12)}"}`)}.${alnum(43)}`

const sarif = (results: unknown[], rules: unknown[] = [], extra: Record<string, unknown> = {}) => ({
  version: '2.1.0',
  runs: [{ tool: { driver: { name: 'x', rules } }, results, ...extra }],
})
const result = (ruleId: string, uri: string, snippet: string, startLine = 1, extra: Record<string, unknown> = {}) => ({
  ruleId,
  message: { text: `${ruleId} found` },
  locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine, snippet: { text: snippet } } } }],
  ...extra,
})

describe('findings : SARIF réels des bancs d\'essai', () => {
  it('gitleaks : secrets masqués, type de secret, gravité native par défaut', () => {
    const out = parseSarif(recorded('gitleaks'), { moduleId: 'gitleaks', moduleCategories: ['secrets'] })
    expect(out.issues).toEqual([])
    expect(out.findings).toHaveLength(3)
    for (const f of out.findings) {
      expect(f.category).toBe('secrets')
      expect(f.secretType).toBe(f.ruleId)
      expect(f.tool).toBe('gitleaks')
      expect(f.nativeSeverity).toBe('level:warning')
      expect(f.fingerprint).toMatch(/^[0-9a-f]{64}$/)
    }
    expect(new Set(out.findings.map(f => f.fingerprint)).size).toBe(3)
    expect(out.findings.map(f => f.path).sort()).toEqual(['.env', '.env', 'config/app.yaml'])
  })

  it('le secret factice du banc d\'essai gitleaks n\'apparaît dans aucun champ, même si l\'outil l\'a laissé', () => {
    const env = readFileSync(`${MODULES}gitleaks/testbed/.env`, 'utf8')
    const values = env.split('\n').filter(l => /^[A-Z_]+=/.test(l)).map(l => l.slice(l.indexOf('=') + 1).trim())
    expect(values.length).toBeGreaterThanOrEqual(2)
    const doc = recorded('gitleaks') as { runs: { results: { message: { text: string }, locations: { physicalLocation: { region: { snippet: { text: string } } } }[] }[] }[] }
    // Version sans --redact : la valeur figure dans l'extrait et le message.
    doc.runs[0]!.results.forEach((r, i) => {
      const v = values[i % values.length]!
      r.locations[0]!.physicalLocation.region.snippet.text = `KEY=${v}`
      r.message.text = `found ${v}`
    })
    const out = parseSarif(doc, { moduleId: 'gitleaks', moduleCategories: ['secrets'] })
    const dump = JSON.stringify(out)
    for (const v of values) expect(dump).not.toContain(v)
    expect(dump).toContain('[secret masqué : ')
  })

  it('OSV-Scanner : avis, paquet, versions corrigées, chemin file:///src', () => {
    const out = parseSarif(recorded('osv-scanner'), { moduleId: 'osv-scanner', moduleCategories: ['sca'] })
    expect(out.findings).toHaveLength(1)
    const f = out.findings[0]!
    expect(f.path).toBe('package-lock.json')
    expect(f.category).toBe('sca')
    expect(f.vulnIds).toEqual(expect.arrayContaining(['CVE-2021-44906', 'GHSA-xvch-5gv4-984h']))
    expect(f.package).toEqual({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['0.2.4', '1.2.6'] })
    expect(f.nativeSeverity).toBe('security-severity:critical')
    expect(f.malicious).toBe(false)
  })

  it('Trivy : vulnérabilité et mauvaises configurations (uriBaseId ROOTPATH)', () => {
    const out = parseSarif(recorded('trivy'), { moduleId: 'trivy', moduleCategories: ['sca', 'iac', 'container', 'sbom', 'secrets'] })
    expect(out.findings).toHaveLength(5)
    const vuln = out.findings.find(f => f.ruleId === 'CVE-2021-44906')!
    expect(vuln.category).toBe('sca')
    expect(vuln.package).toMatchObject({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6', '0.2.4'] })
    expect(vuln.nativeSeverity).toBe('critical')
    const ds = out.findings.filter(f => f.ruleId.startsWith('DS-'))
    expect(ds.map(f => f.category)).toEqual(['iac', 'iac', 'iac', 'iac'])
    expect(ds.every(f => f.path === 'Dockerfile')).toBe(true)
    expect(ds.map(f => f.nativeSeverity).sort()).toEqual(['high', 'high', 'low', 'medium'])
    // Deux règles distinctes sur la même ligne sans extrait : empreintes distinctes.
    expect(new Set(out.findings.map(f => f.fingerprint)).size).toBe(5)
  })
})

describe('findings : Grype (paquet lu dans le message)', () => {
  it('banc d\'essai : paquet, version, écosystème et version corrigée', () => {
    const out = parseSarif(recorded('grype'), { moduleId: 'grype', moduleCategories: ['sca', 'sbom'] })
    expect(out.findings.length).toBeGreaterThan(0)
    const minimist = out.findings.find(f => f.ruleId === 'GHSA-xvch-5gv4-984h-minimist')!
    expect(minimist.package).toEqual({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', fixed: ['1.2.6'] })
    expect(minimist.category).toBe('sca')
    for (const f of out.findings) expect(f.package?.name).toBeTruthy()
    // Ancienne empreinte (sans paquet) gardée pour reprendre le tri.
    expect(minimist.legacyFingerprint).toBe(fingerprintOf({ tool: 'grype', ruleId: minimist.ruleId, path: minimist.path, context: '', pkg: null, vulnId: null, partial: null }))
    expect(minimist.legacyFingerprint).not.toBe(minimist.fingerprint)
  })

  it('1.1.12 : chemins absolus de Grype relatifs à la racine analysée (dir: et sbom:)', () => {
    // Sortie réelle de grype 0.122.1 sur un dépôt Python (dir:/src) : « /requirements.txt ».
    const doc = sarif([
      { ...result('GHSA-2xpw-w6gg-jr37-urllib3', '/requirements.txt', ''), message: { text: 'A high vulnerability in python package: urllib3, version 1.26.5 was found at: /requirements.txt' } },
      { ...result('CVE-2023-32681-requests', '/svc/api/requirements.txt', ''), message: { text: 'A medium vulnerability in python package: requests, version 2.25.0 was found at: /svc/api/requirements.txt' } },
    ])
    const out = parseSarif(doc, { moduleId: 'grype', moduleCategories: ['sca', 'sbom'] })
    expect(out.issues).toEqual([])
    expect(out.findings.map(f => f.path).sort()).toEqual(['requirements.txt', 'svc/api/requirements.txt'])
    expect(out.findings.find(f => f.path === 'requirements.txt')!.package).toMatchObject({ ecosystem: 'PyPI', name: 'urllib3', version: '1.26.5' })
    // Banc d'essai sous la forme qu'écrit vraiment Grype (« /package-lock.json ») : aucun rejet.
    // (L'enregistrement du module a ses chemins ramenés à la racine ; le changer ferait une version du catalogue.)
    const real = recorded('grype') as { runs: { results: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[] }
    for (const r of real.runs[0]!.results) r.locations[0]!.physicalLocation.artifactLocation.uri = `/${r.locations[0]!.physicalLocation.artifactLocation.uri}`
    const bench = parseSarif(real, { moduleId: 'grype', moduleCategories: ['sca', 'sbom'] })
    expect(bench.issues).toEqual([])
    expect(bench.findings.every(f => f.path === 'package-lock.json')).toBe(true)
  })

  it('1.1.12 : la racine relative ne lève aucune autre défense', () => {
    const hostile = sarif([
      result('r1', '/../etc/passwd', ''), result('r2', '/a/%2e%2e/%2e%2e/x', ''), result('r3', 'file:///../x', ''),
      result('r4', 'https://exemple.test/a', ''), result('r5', '/a\u0001b', ''), result('r6', '/a/../../b', ''),
    ])
    const grype = parseSarif(hostile, { moduleId: 'grype', moduleCategories: ['sca'] })
    expect(grype.findings).toEqual([])
    expect(grype.issues).toContainEqual(expect.objectContaining({ code: 'path-outside', detail: '6' }))
    // Un autre module, ou un SARIF externe (J6) au nom de grype : un absolu hors de /src reste refusé.
    for (const ctx of [{ moduleId: 'semgrep', moduleCategories: ['sast'] }, { moduleId: 'grype', moduleCategories: ['sca'], external: true }]) {
      const out = parseSarif(sarif([result('r', '/requirements.txt', '')]), ctx)
      expect(out.findings).toEqual([])
      expect(out.issues).toEqual([{ code: 'path-outside', detail: '1', sample: '/requirements.txt' }])
    }
  })

  it('1.1.12 : document rejeté, la raison dit quel champ est en cause', () => {
    expect(parseSarif({ version: '2.0.0', runs: [] }, { moduleId: 'grype', moduleCategories: [] }).issues)
      .toEqual([{ code: 'invalid-document', detail: 'sarif', sample: 'version 2.0.0 is not 2.1.0' }])
    expect(parseSarif({ version: '2.1.0' }, { moduleId: 'grype', moduleCategories: [] }).issues[0]!.sample).toBe('runs is not an array')
    expect(parseSarif(sarif([{ message: { text: 'x' } }]), { moduleId: 'grype', moduleCategories: [] }).issues)
      .toEqual([{ code: 'invalid-result', detail: '1', sample: 'result without ruleId' }])
  })

  it('type de paquet inconnu ou hérité d\'Object : aucun écosystème', () => {
    expect(packageFromMessage('A high vulnerability in constructor package: x, version 1 was found at: ')?.ecosystem).toBeNull()
    expect(parsePurl('pkg:constructor/x@1')?.ecosystem).toBe('constructor')
  })

  it('re-corrélation (SBOM de purl) : même empreinte avec ou sans chemin', () => {
    const doc = recorded('grype') as { runs: { results: { message: { text: string }, locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[] }
    const withPath = parseSarif(structuredClone(doc), { moduleId: 'grype', moduleCategories: ['sca'] }).findings
    for (const r of doc.runs[0]!.results) {
      r.locations[0]!.physicalLocation.artifactLocation.uri = ''
      r.message.text = r.message.text.replace(/was found at: .*$/, 'was found at: ')
    }
    const noPath = parseSarif(doc, { moduleId: 'grype', moduleCategories: ['sca'] }).findings
    expect(noPath.map(f => f.fingerprint)).toEqual(withPath.map(f => f.fingerprint))
    expect(noPath.every(f => f.package !== null)).toBe(true)
  })
})

describe('findings : documents hostiles', () => {
  const ctx = { moduleId: 'semgrep', moduleCategories: ['sast'] }

  it('chemins sortants rejetés et comptés', () => {
    const out = parseSarif(sarif([
      result('r1', '../../etc/passwd', 'x'),
      result('r2', '/etc/shadow', 'x'),
      result('r3', 'file:///etc/hosts', 'x'),
      result('r4', 'https://exemple.test/a.js', 'x'),
      result('r5', 'src/%2e%2e/%2e%2e/x', 'x'),
      result('r6', 'src\\..\\..\\x', 'x'),
      result('r7', 'src/ok.ts', 'x'),
    ]), ctx)
    expect(out.findings.map(f => f.path)).toEqual(['src/ok.ts'])
    expect(out.issues).toContainEqual({ code: 'path-outside', detail: '6', sample: '../../etc/passwd' })
  })

  it('HTML et caractères de contrôle conservés comme texte, bornés', () => {
    const html = '<img src=x onerror=alert(1)><script>alert(2)</script>\u0007'
    const out = parseSarif(sarif([{ ...result('xss', 'a.html', html), message: { text: `${html}${'a'.repeat(5000)}` } }],
      [{ id: 'xss', shortDescription: { text: html } }]), ctx)
    const f = out.findings[0]!
    expect(f.title).toContain('<script>')
    expect(f.title).not.toContain('\u0007')
    expect(f.message!.length).toBeLessThanOrEqual(4000)
  })

  it('1.6.1 : chemin de la donnée (codeFlows), masqué, borné, écarté si une étape est fausse ou pour un secret', () => {
    const at = (uri: unknown, startLine: unknown, text = 'x = y', kinds?: unknown) => ({ kinds, location: { physicalLocation: { artifactLocation: { uri }, region: { startLine, snippet: { text } } } } })
    const parse = (steps: unknown, rule = 'r', extra: Record<string, unknown> = {}) =>
      parseSarif(sarif([{ ...result(rule, 'b.js', 'x'), ...extra, codeFlows: [{ threadFlows: [{ locations: steps }] }] }]), ctx).findings[0]!.dataFlow
    const jwt = fakeJwt()
    const flow = parse([at('file:///src/a.js', 3, `q = req.query.q // ${jwt}`), at('a.js', 5, 'run(q)', ['call']), at('b.js', 7), at('b.js', 9, 'exec(q)')])!
    expect(flow.map(s => [s.kind, s.path, s.line])).toEqual([['source', 'a.js', 3], ['call', 'a.js', 5], ['step', 'b.js', 7], ['sink', 'b.js', 9]])
    expect(flow[0]!.snippet).toContain('req.query.q')
    expect(JSON.stringify(flow)).not.toContain(jwt)
    const hex = randomBytes(20).toString('hex')
    expect(JSON.stringify(parse([at('k.js', 1, `const v = '${hex}'`), at('b.js', 2)]))).not.toContain(hex)
    for (const bad of [[at('a.js', 1)], [at('a.js', 1), at('../../etc/passwd', 2)], [at('a.js', 1), at('b.js', 0)], [at(4, 1), at('b.js', 1)],
      Array.from({ length: 41 }, () => at('a.js', 1)), 'texte', [null, 3]]) expect(parse(bad)).toBeUndefined()
    const steps = [at('a.js', 1), at('b.js', 2)]
    expect(parse(steps)).toHaveLength(2)
    expect(parseSarif({ ...sarif([{ ...result('k', 'b.js', 'x'), codeFlows: [{ threadFlows: [{ locations: steps }] }] }]) }, { moduleId: 'gitleaks', moduleCategories: ['secrets'] }).findings[0]!.dataFlow).toBeUndefined()
  })

  it('1.6.1 : suivi entre fichiers incomplet lu dans les propriétés de l’enveloppe, jamais d’un document externe', () => {
    const doc = (interfile: unknown, rules?: unknown) => sarif([], [], { properties: { scanoria: { interfile, interfile_late_rules: rules } } })
    expect(parseSarif(doc('partial', ['scanoria-a', 3, '<b>x</b>']), ctx).interfile).toEqual({ state: 'partial', rules: ['scanoria-a'] })
    expect(parseSarif(doc('failed'), ctx).interfile).toEqual({ state: 'failed', rules: [] })
    expect(parseSarif(doc('complete'), ctx).interfile).toBeUndefined()
    expect(parseSarif(doc('partial'), { ...ctx, external: { source: 'x', toolLabel: null } as never }).interfile).toBeUndefined()
  })

  it('1.4.9 : annotation du code (suppressions SARIF), jamais pour un secret, un avis malveillant ni un document externe', () => {
    const parse = (suppressions: unknown, c: ParseContext = ctx, rule = 'r') =>
      parseSarif(sarif([{ ...result(rule, 'a.js', 'x'), suppressions }]), c).findings.map(f => f.suppressed)
    expect(parse([{ kind: 'inSource' }])).toEqual([true])
    expect(parse([{ kind: 'inSource', status: 'accepted' }])).toEqual([true])
    for (const s of [undefined, [], 'x', [null], [{ kind: 'external' }], [{ kind: 'inSource', status: 'rejected' }], [{ kind: 'inSource' }, { kind: 'external' }]]) expect(parse(s)).toEqual([undefined])
    expect(parse([{ kind: 'inSource' }], { ...ctx, external: true })).toEqual([undefined])
    expect(parse([{ kind: 'inSource' }], ctx, 'MAL-2026-1')).toEqual([undefined])
    expect(parse([{ kind: 'inSource' }], { moduleId: 'gitleaks', moduleCategories: ['secrets'] })).toEqual([undefined])
  })

  it('1.4.19 : règle sans objet notée par le runner, jamais pour une raison inconnue, un secret, une vulnérabilité ni un document externe', () => {
    const parse = (reason: unknown, c: ParseContext = ctx, rule = 'r') =>
      parseSarif(sarif([{ ...result(rule, 'a.yml', 'x'), properties: { 'scanoria/not-applicable': reason } }]), c).findings.map(f => f.notApplicable)
    expect(parse('loopback')).toEqual(['loopback'])
    for (const r of [undefined, 'autre', 1, ['loopback']]) expect(parse(r)).toEqual([undefined])
    expect(parse('loopback', { ...ctx, external: true })).toEqual([undefined])
    expect(parse('loopback', ctx, 'CVE-2026-0001')).toEqual([undefined])
    expect(parse('loopback', { moduleId: 'gitleaks', moduleCategories: ['secrets'] })).toEqual([undefined])
  })

  it('1.4.19 : raisons connues du runner, dans le même ordre', () => {
    const py = readFileSync(fileURLToPath(new URL('../../../src/rootfs/usr/lib/scanoria/py/scanoria/sourcecontext.py', import.meta.url)), 'utf8')
    const reasons = /^REASONS = \(([^)]*)\)/m.exec(py)![1]!
    expect([...reasons.matchAll(/"([a-z-]+)"/g)].map(m => m[1])).toEqual([...NOT_APPLICABLE])
  })

  it('1.4.19 : Trivy sans version corrigée : aucune, pas « Link: »', () => {
    const text = (fixed: string) => `Package: pillow\nInstalled Version: 13.0.0\nVulnerability CVE-2026-0001\nSeverity: MEDIUM\nFixed Version: ${fixed}\nLink: [CVE-2026-0001](https://exemple.test)`
    expect(packageFromMessage(text(''))!.fixed).toEqual([])
    expect(packageFromMessage(text('13.0.1, 14.0.0'))!.fixed).toEqual(['13.0.1', '14.0.0'])
  })

  it('trop de résultats : borné et signalé', () => {
    const many = Array.from({ length: MAX_RESULTS + 5 }, (_, i) => result('r', `f${i}.js`, `line ${i}`))
    const out = parseSarif(sarif(many), ctx)
    expect(out.findings).toHaveLength(MAX_RESULTS)
    expect(out.issues).toContainEqual({ code: 'truncated', detail: String(MAX_RESULTS + 5) })
  })

  it('document invalide, résultats sans règle, version inconnue', () => {
    expect(parseSarif('nope', ctx).issues[0]!.code).toBe('invalid-document')
    expect(parseSarif({ version: '1.0.0', runs: [] }, ctx).issues[0]!.code).toBe('invalid-document')
    const out = parseSarif(sarif([null, { message: { text: 'x' } }, result('ok', 'a', 'b')]), ctx)
    expect(out.findings).toHaveLength(1)
    expect(out.issues).toContainEqual({ code: 'invalid-result', detail: '2', sample: 'result is not an object' })
  })

  it('un nom de fichier « MAL-… » cité dans un message ne marque pas un paquet malveillant', () => {
    const out = parseSarif(sarif([{ ...result('generic-api-key', 'MAL-2024-1234.txt', 'x'), message: { text: 'secret in MAL-2024-1234.txt' } }]),
      { moduleId: 'gitleaks', moduleCategories: ['secrets'] })
    expect(out.findings[0]!.malicious).toBe(false)
    expect(out.findings[0]!.vulnIds).toEqual([])
  })

  it('avis MAL- d\'OSV : malveillant', () => {
    const out = parseSarif(sarif([{ ...result('MAL-2024-1234', 'package-lock.json', ''), message: { text: 'Package \'evil-pkg@1.0.0\' is vulnerable to \'MAL-2024-1234\'.' } }]),
      { moduleId: 'osv-scanner', moduleCategories: ['sca'] })
    expect(out.findings[0]).toMatchObject({ malicious: true, vulnIds: ['MAL-2024-1234'], package: { name: 'evil-pkg', version: '1.0.0', ecosystem: 'npm' } })
  })
})

describe('findings : empreintes stables (G19)', () => {
  const ctx = { moduleId: 'semgrep', moduleCategories: ['sast'] }
  const code = 'const q = "SELECT * FROM t WHERE id = " + req.query.id'

  it('un déplacement de code (lignes, indentation) ne change pas l\'empreinte', () => {
    const a = parseSarif(sarif([result('sqli', 'src/a.js', code, 10)]), ctx).findings[0]!
    const b = parseSarif(sarif([result('sqli', 'src/a.js', `    ${code.replace(/ /g, '  ')}\n`, 250)]), ctx).findings[0]!
    expect(b.fingerprint).toBe(a.fingerprint)
  })

  it('une modification réelle, un autre fichier ou une autre règle en créent une nouvelle', () => {
    const a = parseSarif(sarif([result('sqli', 'src/a.js', code)]), ctx).findings[0]!
    expect(parseSarif(sarif([result('sqli', 'src/a.js', code.replace('id', 'name'))]), ctx).findings[0]!.fingerprint).not.toBe(a.fingerprint)
    expect(parseSarif(sarif([result('sqli', 'src/b.js', code)]), ctx).findings[0]!.fingerprint).not.toBe(a.fingerprint)
    expect(parseSarif(sarif([result('xss', 'src/a.js', code)]), ctx).findings[0]!.fingerprint).not.toBe(a.fingerprint)
  })

  it('occurrences identiques sans contexte : rang d\'occurrence', () => {
    const out = parseSarif(sarif([result('r', 'a.js', '', 5), result('r', 'a.js', '', 9)]), ctx)
    expect(new Set(out.findings.map(f => f.fingerprint)).size).toBe(2)
  })

  it('partialFingerprints utilisés quand non vides ; dépendance : écosystème, nom, version, avis', () => {
    const pf = (h: string) => parseSarif(sarif([result('r', 'a.js', code, 1, { partialFingerprints: { primaryLocationLineHash: h } })]), ctx).findings[0]!.fingerprint
    expect(pf('abc')).toBe(pf('abc'))
    expect(pf('abc')).not.toBe(pf('def'))
    const dep = (path: string) => fingerprintOf({ tool: 'trivy', ruleId: 'CVE-2021-44906', path, context: '', pkg: { ecosystem: 'npm', name: 'm', version: '1', fixed: [] }, vulnId: 'CVE-2021-44906', partial: null })
    expect(dep('a/package-lock.json')).toBe(dep('b/package-lock.json'))
  })
})

describe('findings : normalisation', () => {
  it('chemins', () => {
    expect(normalizePath('./src//a.ts')).toBe('src/a.ts')
    expect(normalizePath('file:///src/a%20b.ts')).toBe('a b.ts')
    expect(normalizePath('a.ts', 'file:///src/')).toBe('a.ts')
    expect(normalizePath(undefined)).toBe('')
    expect(normalizePath('a/\u0000b')).toBeNull()
    expect(normalizePath('%E0%A4%A')).toBeNull()
    expect(normalizePath('x'.repeat(3000))).toBeNull()
    expect(normalizePath('/src')).toBe('')
  })

  it('CWE, avis, paquets, écosystèmes', () => {
    expect(extractCwe([['external/cwe/cwe-79', 'CWE-89: SQL'], 'cwe_22', 352, ['x']])).toEqual(['CWE-79', 'CWE-89', 'CWE-22', 'CWE-352'])
    expect(extractVulnIds(['CVE-2024-12345 and GHSA-abcd-efgh-jkmp? no', ['PYSEC-2021-1', 'GO-2023-1234']])).toEqual(['CVE-2024-12345', 'PYSEC-2021-1', 'GO-2023-1234'])
    expect(isVulnId('CVE-2024-1234')).toBe(true)
    expect(isVulnId('CVE-2024-1234x')).toBe(false)
    expect(primaryVulnId(['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'])).toBe('CVE-2021-44906')
    expect(primaryVulnId([])).toBeNull()
    expect(parsePurl('pkg:npm/%40scope/name@1.0.0?x=1')).toEqual({ ecosystem: 'npm', name: '@scope/name', version: '1.0.0', fixed: [] })
    expect(parsePurl('pkg:golang/x/y')).toMatchObject({ ecosystem: 'Go', version: null })
    expect(parsePurl('nope')).toBeNull()
    expect(parsePurl('pkg:npm/%E0%A4%A@1')).toBeNull()
    expect(packageFromMessage('nothing')).toBeNull()
    expect(packageFromMessage('A high vulnerability in npm package: @scope/ws, version 8.17.0 was found at: ')).toEqual({ ecosystem: 'npm', name: '@scope/ws', version: '8.17.0', fixed: [] })
    expect(packageFromMessage('A low vulnerability in go-module package: golang.org/x/net, version v0.1.0 was found at: /go.mod')).toMatchObject({ ecosystem: 'Go', name: 'golang.org/x/net' })
    expect(ecosystemFromPath('a/poetry.lock')).toBe('PyPI')
    expect(ecosystemFromPath('README.md')).toBeNull()
    expect(ecosystemFromPath(null)).toBeNull()
    expect(cleanText(42, 10)).toBe('')
  })

  it('catégories', () => {
    expect(inferCategory({ moduleCategories: ['sast'], tags: [], hasVuln: false, hasPackage: false })).toBe('sast')
    expect(inferCategory({ moduleCategories: ['container'], tags: [], hasVuln: true, hasPackage: true })).toBe('container')
    // Une CVE vue par un test d'application reste un résultat de l'application (Nuclei).
    expect(inferCategory({ moduleCategories: ['dast'], tags: [], hasVuln: true, hasPackage: false })).toBe('dast')
    expect(inferCategory({ moduleCategories: ['sca', 'secrets'], tags: ['secret'], hasVuln: false, hasPackage: false })).toBe('secrets')
    expect(inferCategory({ moduleCategories: ['licenses'], tags: ['license'], hasVuln: false, hasPackage: false })).toBe('licenses')
    expect(inferCategory({ moduleCategories: [], tags: [], hasVuln: false, hasPackage: false })).toBe('quality')
  })
})

describe('findings : gravités (G5)', () => {
  it('clé native : étiquette, puis security-severity, puis niveau SARIF', () => {
    expect(nativeKey({ label: 'CRITICAL', score: 1, level: 'note' })).toBe('critical')
    expect(nativeKey({ score: '7.5', level: 'note' })).toBe('security-severity:high')
    expect(nativeKey({ level: 'error' })).toBe('level:error')
    expect(nativeKey({})).toBe('level:warning')
    expect(nativeKey({ label: 'bizarre', level: 'nope' })).toBe('level:warning')
  })

  it('défauts du § 12.6 et table du manifeste', () => {
    expect(defaultSeverity('level:error')).toBe('high')
    expect(defaultSeverity('level:warning')).toBe('medium')
    expect(defaultSeverity('level:note')).toBe('low')
    expect(defaultSeverity('level:none')).toBe('info')
    expect(defaultSeverity('security-severity:critical')).toBe('critical')
    expect(defaultSeverity('weird')).toBe('medium')
    expect([9, 7, 4, 0.1, 0].map(severityFromScore)).toEqual(['critical', 'high', 'medium', 'low', 'info'])
    expect(originSeverity('level:warning', { WARNING: 'high' })).toBe('high')
    expect(originSeverity('critical', { critical: 'nope' })).toBe('critical')
    expect(originSeverity('level:note', null)).toBe('low')
  })
})

describe('findings : CycloneDX', () => {
  it('vulnérabilités rattachées aux composants', () => {
    const doc = {
      bomFormat: 'CycloneDX', specVersion: '1.5',
      components: [{ 'bom-ref': 'c1', 'name': 'minimist', 'version': '1.2.5', 'purl': 'pkg:npm/minimist@1.2.5' },
        { 'bom-ref': 'c2', 'name': 'lib', 'version': '2', 'components': [{ 'bom-ref': 'c3', 'name': 'inner', 'version': '1' }] }],
      vulnerabilities: [
        { id: 'CVE-2021-44906', ratings: [{ score: 9.8, severity: 'critical' }], cwes: [1321], description: 'Prototype pollution', affects: [{ ref: 'c1' }, { ref: 'c3' }, { ref: 'missing' }] },
        { id: 'X-1', affects: [{ ref: 'c2' }] },
        'junk',
      ],
    }
    const out = parseCycloneDx(doc, { moduleId: 'grype', moduleCategories: ['sca'] })
    expect(out.findings).toHaveLength(3)
    const first = out.findings.find(f => f.package?.name === 'minimist')!
    expect(first).toMatchObject({ category: 'sca', nativeSeverity: 'critical', cwe: ['CWE-1321'], package: { ecosystem: 'npm' } })
    expect(out.findings.find(f => f.package?.name === 'inner')!.package!.ecosystem).toBeNull()
    expect(parseCycloneDx({}, { moduleId: 'x', moduleCategories: [] }).issues[0]!.code).toBe('invalid-document')
  })
})

describe('findings : masquage des secrets (F7)', () => {
  it('motifs connus masqués avec type et longueur', () => {
    const jwt = fakeJwt()
    const aws = `AKIA${alnum(40).toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16).padEnd(16, 'Q')}`
    const gh = `ghp_${alnum(36)}`
    const pw = alnum(14)
    const text = `token=${jwt}\naws ${aws}\nGH ${gh}\npassword: "${pw}"\nhttps://u:${pw}@exemple.test/x\nAuthorization: Bearer ${alnum(30)}`
    const { text: out, found } = redactText(text)
    for (const v of [jwt, aws, gh, pw]) expect(out).not.toContain(v)
    expect(out).toContain(`[secret masqué : jwt, longueur ${jwt.length}]`)
    expect(found.map(f => f.type)).toEqual(expect.arrayContaining(['jwt', 'aws-access-key', 'github-token', 'assignment', 'url-password', 'bearer']))
    // Idempotent.
    expect(redact(out)).toBe(out)
  })

  it('clé privée PEM, chaînes aléatoires en mode agressif seulement', () => {
    const pem = ['-----BEGIN', ' RSA PRIVATE KEY-----\n', alnum(64), '\n-----END RSA PRIVATE', ' KEY-----'].join('')
    expect(redact(`x ${pem} y`)).toBe(`x [secret masqué : private-key, longueur ${pem.length}] y`)
    const random = alnum(32)
    expect(redact(`value ${random}`)).toContain(random)
    expect(redact(`value ${random}`, { aggressive: true })).not.toContain(random)
    expect(redact('a_long_identifier_name_without_digits', { aggressive: true })).toBe('a_long_identifier_name_without_digits')
    expect(redact('Package: minimist author: someone token in file')).toBe('Package: minimist author: someone token in file')
  })

  it('secret sans mot-clé : l\'extrait d\'un résultat de secret n\'est jamais gardé ; CWE-798 = SAST masqué hors module de secrets (1.1.11)', () => {
    const value = `Xq7!mZ9pLr2#${alnum(8)}&kLm`
    const out = parseSarif(sarif([result('generic-api-key', 'a.cfg', `value ${value} end`)]), { moduleId: 'gitleaks', moduleCategories: ['secrets'] })
    expect(JSON.stringify(out)).not.toContain(value)
    expect(out.findings[0]!.snippet).toMatch(/^\[secret masqué : snippet, longueur \d+\]$/)
    const sast = parseSarif(sarif([result('hardcoded', 'a.py', `pw = "${value}"`, 1, { properties: { tags: ['CWE-798'] } })]), { moduleId: 'semgrep', moduleCategories: ['sast'] })
    // 1.1.11 : heuristique d'un analyseur de code, pas un secret à révoquer ; extrait masqué quand même.
    expect(sast.findings[0]).toMatchObject({ category: 'sast', secretType: null })
    expect(sast.findings[0]!.snippet).toMatch(/^\[secret masqué : snippet, longueur \d+\]$/)
    expect(JSON.stringify(sast)).not.toContain(value)
    // Empreinte inchangée par le reclassement (G19) : même contexte masqué qu'un secret.
    const asSecret = parseSarif(sarif([result('hardcoded', 'a.py', `pw = "${value}"`, 1, { properties: { tags: ['CWE-798'] } })]), { moduleId: 'semgrep', moduleCategories: ['sast', 'secrets'] })
    expect(asSecret.findings[0]).toMatchObject({ category: 'secrets', secretType: 'hardcoded' })
    expect(asSecret.findings[0]!.fingerprint).toBe(sast.findings[0]!.fingerprint)
    // Module de secrets : CWE-798 reste un secret.
    const trivy = parseSarif(sarif([result('aws-key', 'a.py', `k = "${value}"`, 1, { properties: { tags: ['CWE-798'] } })]), { moduleId: 'trivy', moduleCategories: ['sca', 'iac', 'container', 'secrets'] })
    expect(trivy.findings[0]).toMatchObject({ category: 'secrets' })
    // Document externe (J6) : échec fermé, CWE-798 reste un secret.
    const ext = parseSarif(sarif([result('hardcoded', 'a.py', `pw = "${value}"`, 1, { properties: { tags: ['CWE-798'] } })]), { moduleId: 'external', moduleCategories: ['sast'], external: true })
    expect(ext.findings[0]).toMatchObject({ category: 'secrets' })
  })

  it('aucun retour arrière quadratique ; texte borné', () => {
    const t0 = Date.now()
    redact(`token${' '.repeat(200_000)}x`)
    redact(`Bearer${' '.repeat(200_000)}x`)
    redact(`password${'a'.repeat(200_000)}`, { aggressive: true })
    expect(Date.now() - t0).toBeLessThan(2000)
    expect(redact('a'.repeat(20_000)).length).toBeLessThanOrEqual(8001)
  })

  it('forme d\'une valeur', () => {
    expect(secretShape('0123', 't')).toEqual({ type: 't', length: 4, charset: 'digits' })
    expect(secretShape('deadbeef').charset).toBe('hex')
    expect(secretShape('abcXYZ1').charset).toBe('alnum')
    expect(secretShape('ab-_c').charset).toBe('base64url')
    expect(secretShape('ab+/c==').charset).toBe('base64')
    expect(secretShape('a b').charset).toBe('printable')
    expect(entropy('aaaa')).toBe(0)
  })
})

describe('G19 : empreintes inchangées par le masquage élargi de la 0.4', () => {
  // Extraits que le masquage de la 0.4 traite autrement que celui de la 0.3,
  // construits par morceaux (aucun secret d'apparence réelle dans le dépôt).
  const CASES = [
    'password = "un deux trois quatre"',
    `const k = '${'AI' + 'za'}${'Bc1De2Fg3Hi4Jk5Lm6No7Pq8Rs9Tu0Vw1Xy2'.slice(0, 35)}'`,
    `Authorization: ${'Ba' + 'sic'} ${'Zm9vOmJhcg'.repeat(3)}`,
    'auth=abc',
    `jdbc:postgresql://user:p${'@'}ss@db.exemple.test/base`,
    'client_secret: "xyz"',
    'x = 1',
  ]
  // Empreintes calculées par le code de main avant la 0.4 (commit c6f7b32), sur ces mêmes entrées.
  const GOLDEN = [
    '88002f3e8c141ad79f41f0489312a45e86ed03cd1fa8f1d49552477a969054c8',
    'e56fe8bd76e936695b45611f67884ddc521f4617f8b978b19f94035b45096ea1',
    '43f5fb12256230115b42833bf5b9c993061310d2ff1aa35cf56a89fcaaddacf8',
    '25cb1ba6633b6df9876e209b7fcb36f3024a44877738227679dc67a7c169473c',
    'b5e576414052cb46a48c13247420753c555a55eda1bf47844c4de4b18bd58c18',
    '9fa3d104319607fb25355ab3cafb16f89a075d2ae3d6789aef107b7736c22270',
    '76edd6016e6c7f17d4276ab90dcc8ee132d82f7461b36306e852804e5fe7bc57',
  ]

  it('même empreinte qu’avant la PR, extrait masqué plus largement', () => {
    const doc = sarif(CASES.map((s, i) => result('python.rule', `app/f${i}.py`, s)).map(r => ({ ...r, message: { text: 'm' } })))
    const out = parseSarif(doc, { moduleId: 'semgrep', moduleCategories: ['sast'] })
    expect(out.findings.map(f => f.fingerprint)).toEqual(GOLDEN)
    // L'affichage, lui, profite du masquage élargi.
    expect(out.findings[0]!.snippet).not.toContain('trois')
    expect(out.findings[2]!.snippet).not.toContain('Zm9v')
    expect(out.findings[4]!.snippet).toContain('@db.exemple.test/base')
    expect(out.findings[4]!.snippet).not.toContain('@ss')
  })
})

describe('exécution déclarée en échec (G13)', () => {
  const ctx = { moduleId: 'modelscan', moduleCategories: ['sast'] }
  const doc = (ok: boolean | undefined) => ({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'm' } }, invocations: [{ executionSuccessful: ok }], results: [] }],
  })
  it('executionSuccessful false : problème « tool-error », jamais « aucun résultat » silencieux', () => {
    expect(parseSarif(doc(false), ctx).issues).toEqual([{ code: 'tool-error', detail: '1' }])
  })
  it('exécution réussie ou non déclarée : aucun problème', () => {
    expect(parseSarif(doc(true), ctx).issues).toEqual([])
    expect(parseSarif(doc(undefined), ctx).issues).toEqual([])
  })
})

describe('1.1.12 : raison d\'une sortie rejetée (journal, couverture)', () => {
  it('une ligne précise par code', async () => {
    const { outputErrorReason } = await import('../../server/findings/ingest')
    expect(outputErrorReason({ code: 'path-outside', output: 'sarif', detail: '6', sample: '/requirements.txt' }))
      .toBe('SARIF output: 6 result(s) point outside the analysed repository (first: /requirements.txt)')
    expect(outputErrorReason({ code: 'invalid-document', output: 'sarif', detail: 'sarif', sample: 'version 2.0.0 is not 2.1.0' }))
      .toBe('SARIF output: not a valid SARIF 2.1.0 document (version 2.0.0 is not 2.1.0)')
    expect(outputErrorReason({ code: 'invalid-json', output: 'cyclonedx' })).toBe('CycloneDX output: not valid JSON')
    expect(outputErrorReason({ code: 'output-too-large', detail: '99' })).toBe('output: file too large (99 bytes)')
  })
})

describe('1.1.12 : raison traduite au rendu', () => {
  it('français et anglais, code inconnu borné', async () => {
    const { outputErrorReason } = await import('#shared/output-error')
    expect(outputErrorReason({ code: 'invalid-result', output: 'sarif', detail: '2', sample: 'result without ruleId' }, 'fr'))
      .toBe('sortie SARIF : 2 résultat(s) mal formé(s) (premier : result without ruleId)')
    expect(outputErrorReason({ code: 'x'.repeat(200) }, 'en')).toBe(`output: ${'x'.repeat(64)}`)
  })
})
