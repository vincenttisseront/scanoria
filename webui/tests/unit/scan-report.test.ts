// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Rapport d'une analyse (§ 6.3) : résumé « En bref » sans IA, page HTML
// échappée et sans script, PDF lisible, trous de couverture en clair.

import { describe, expect, it } from 'vitest'
import { admissibleRows } from '../../server/reports/consolidated'
import type { FindingRow } from '../../server/findings/triage'
import { gapLine, plainSummary, scanReportHtml, scanReportPdf, type ScanReportData } from '../../server/reports/scan-report'

const zero = () => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 })

function report(over: Partial<ScanReportData> = {}): ScanReportData {
  return {
    locale: 'fr',
    generated_at: '2026-12-02T10:00:00.000Z',
    project: { slug: 'portail', name: 'Portail' },
    scan: { id: '00000000-0000-4000-8000-000000000002', number: 7, ref: 'main', commit: 'abcdef0123456789', trigger: 'manual', profile: 'complet', status: 'done', verdict: 'passed', started_at: '2026-12-02T09:00:00.000Z', finished_at: '2026-12-02T09:03:05.000Z', duration_s: 185 },
    reasons: [],
    counts: { open: zero(), new_open: zero(), accepted: 0, false_positive: 0, fixed: 0, secrets: 0, malicious: 0, kev: 0 },
    modules: [{ id: 'gitleaks', version: '8.0.0', status: 'ok', results: 0, duration_s: 4 }],
    gaps: [],
    findings: [],
    findings_total: 0,
    truncated: false,
    ai: null,
    ...over,
  }
}

describe('résumé « En bref » (sans IA)', () => {
  it('verdict favorable, rien à traiter', () => {
    const b = plainSummary(report())
    expect(b.headline).toContain('Rien de bloquant')
    expect(b.facts).toEqual(['Aucun problème de sécurité à traiter n\'a été trouvé.'])
    expect(b.actions).toEqual(['Rien à faire : la version peut suivre son cours.'])
  })

  it('verdict défavorable : comptes, secrets, paquets malveillants, actions dans l\'ordre', () => {
    const open = { ...zero(), critical: 1, high: 2, low: 3 }
    const b = plainSummary(report({ scan: { ...report().scan, verdict: 'failed' }, counts: { open, new_open: { ...zero(), high: 1 }, accepted: 2, false_positive: 0, fixed: 0, secrets: 1, malicious: 1, kev: 0 }, gaps: ['x'] }))
    expect(b.headline).toContain('ne doit pas être publiée')
    expect(b.facts[0]).toBe('6 problème(s) à traiter, dont 3 grave(s) (gravité critique ou élevée).')
    expect(b.facts.join(' ')).toContain('1 sont apparus')
    expect(b.facts.join(' ')).toContain('secret(s)')
    expect(b.facts.join(' ')).toContain('acceptés pour un temps')
    expect(b.facts.join(' ')).toContain('pas pu être vérifiées (1)')
    expect(b.actions[0]).toContain('paquets malveillants')
    expect(b.actions[1]).toContain('Vérifier les secrets signalés')
  })

  it('non concluant ou en cours ; anglais', () => {
    expect(plainSummary(report({ scan: { ...report().scan, verdict: 'inconclusive' } })).actions.join(' ')).toContain('Relancer')
    expect(plainSummary(report({ scan: { ...report().scan, status: 'running', verdict: null } })).headline).toContain('provisoire')
    expect(plainSummary(report({ locale: 'en' })).headline).toContain('Nothing blocking')
  })
})

describe('page HTML et PDF', () => {
  const hostile = report({
    counts: { open: { ...zero(), high: 1 }, new_open: zero(), accepted: 0, false_positive: 0, fixed: 0, secrets: 0, malicious: 0, kev: 0 },
    findings: [{ severity: 'high', title: '<script>alert(1)</script>', tools: ['semgrep'], location: 'src/<img src=x>.js:3', vulns: [], status: 'new', is_new: true, secret: false }],
    findings_total: 1,
    ai: { text: 'Résumé <b>IA</b>', model: 'modele:7b', digest: 'sha256:abc' },
  })

  it('tout est échappé, aucun script ni ressource externe', () => {
    const h = scanReportHtml(hostile)
    expect(h).not.toContain('<script')
    expect(h).not.toContain('<img')
    expect(h).toContain('&lt;script&gt;')
    expect(h).not.toMatch(/(src|href)=["']https?:/)
    expect(h).toContain('Résumé proposé par IA')
    expect(h).toContain('@media print')
    expect(h).toContain('lang="fr"')
  })

  it('reste des problèmes compté quand la liste est coupée', () => {
    expect(scanReportHtml({ ...hostile, findings_total: 12 })).toContain('11 autres problèmes')
  })

  it('PDF produit sans erreur, caractères hors WinAnsi remplacés', async () => {
    const pdf = await scanReportPdf({ ...hostile, project: { slug: 'portail', name: 'Portail 🚀 ✓' } })
    expect(Buffer.from(pdf).subarray(0, 5).toString()).toBe('%PDF-')
    expect(pdf.length).toBeGreaterThan(1000)
  })
})

describe('trous de couverture en clair', () => {
  it('formes connues, catégorie et module ; « sans fichier concerné » n\'est pas un trou', () => {
    expect(gapLine({ kind: 'language-without-module', language: 'Go' }, 'fr')).toBe('Langage sans outil d\'analyse : Go')
    expect(gapLine({ kind: 'lockfile-missing', manifest: 'package.json' }, 'en')).toBe('Lockfile missing for package.json')
    expect(gapLine({ kind: 'not-applicable', module: 'hadolint' }, 'fr')).toBeNull()
    expect(gapLine({ kind: 'profile-category', category: 'iac' }, 'fr')).toBe('Catégorie non couverte : iac')
    expect(gapLine({ kind: 'profile-module', module: 'sonarqube' }, 'fr')).toBe('Outil indisponible : sonarqube')
    expect(gapLine(null, 'fr')).toBeNull()
  })
})

describe('rapport complet : raisons, failles exploitées, trous, liste partielle', () => {
  const full = (locale: 'fr' | 'en') => report({
    locale,
    scan: { ...report().scan, verdict: 'failed', trigger: 'weird', commit: null, started_at: null, finished_at: null, duration_s: null },
    reasons: [{ code: 'severity-threshold', count: 2, severity: 'critical', module: null }, { code: 'module-error', count: null, severity: null, module: 'trivy' }],
    counts: { open: { ...zero(), critical: 1, medium: 1 }, new_open: { ...zero(), critical: 1 }, accepted: 0, false_positive: 0, fixed: 0, secrets: 1, malicious: 0, kev: 1 },
    modules: [{ id: 'trivy', version: '0.1', status: 'error', results: null, duration_s: null }, { id: 'osv', version: '2', status: 'ok', results: 3, duration_s: 75 }],
    gaps: ['Fichier de verrouillage absent pour package.json'],
    findings: [
      { severity: 'critical', title: 'minimist vulnérable', tools: ['osv-scanner', 'trivy'], location: null, vulns: ['CVE-2021-44906', 'GHSA-xvch'], status: 'new', is_new: true, secret: false },
      { severity: 'odd', title: 'Jeton CVE-1', tools: ['gitleaks'], location: 'a.env:1', vulns: ['CVE-1'], status: 'confirmed', is_new: false, secret: true },
    ],
    findings_total: 2,
    truncated: true,
    ai: { text: 'Deux points à corriger.', model: 'modele:7b', digest: null },
  })

  it('HTML : raisons, outils, identifiants hors titre, trous, durée, liste partielle', () => {
    const h = scanReportHtml(full('fr'))
    // 1.1.11 : raisons en clair (code inconnu gardé tel quel), gravité traduite.
    expect(h).toContain('severity-threshold · × 2 · critique')
    expect(h).toContain('Outil en échec · trivy')
    expect(h).toContain('minimist vulnérable (CVE-2021-44906, GHSA-xvch)')
    expect(h).toContain('Jeton CVE-1</td>')
    expect(h).toContain('osv-scanner, trivy')
    expect(h).toContain('Fichier de verrouillage absent')
    expect(h).toContain('1 min 15 s')
    expect(h).toContain('weird')
    expect(h).toContain('20 000 premiers')
    expect(h).toContain('faille déjà exploitée')
    const b = plainSummary(full('fr'))
    expect(b.actions).toEqual([expect.stringContaining('Vérifier les secrets'), expect.stringContaining('Corriger d\'abord')])
  })

  it('anglais, sans verdict, en erreur', () => {
    const en = scanReportHtml(full('en'))
    expect(en).toContain('lang="en"')
    expect(en).toContain('What blocks')
    expect(en).toContain('first 20,000 results')
    const err = plainSummary(report({ locale: 'en', scan: { ...report().scan, status: 'error', verdict: null } }))
    expect(err.headline).toContain('did not complete')
    expect(err.actions.join(' ')).toContain('Run the scan again')
    expect(scanReportHtml(report({ scan: { ...report().scan, status: 'error', verdict: null } }))).toContain('Aucun problème ouvert.')
  })

  it('PDF complet, en français et en anglais', async () => {
    for (const l of ['fr', 'en'] as const) {
      const pdf = await scanReportPdf({ ...full(l), findings_total: 9 })
      expect(Buffer.from(pdf).subarray(0, 5).toString()).toBe('%PDF-')
    }
    const empty = await scanReportPdf(report({ scan: { ...report().scan, verdict: null, status: 'running' } }))
    expect(empty.length).toBeGreaterThan(500)
  })

  it('1.1.12 : sortie rejetée, la raison précise est reprise', () => {
    const g = { kind: 'output-error', module: 'grype', code: 'path-outside', output: 'sarif', detail: '6', sample: '/requirements.txt', reason: 'SARIF output: 6 result(s) point outside the analysed repository (first: /requirements.txt)' }
    expect(gapLine(g, 'fr')).toBe('Sortie de grype rejetée : sortie SARIF : 6 résultat(s) désignent un fichier hors du dépôt analysé (premier : /requirements.txt)')
    expect(gapLine(g, 'en')).toBe('Output of grype rejected: SARIF output: 6 result(s) point outside the analysed repository (first: /requirements.txt)')
    expect(gapLine({ kind: 'output-error', module: 'trivy' }, 'fr')).toBe('Sortie de trivy illisible')
  })

  it('toutes les formes de trou, en français et en anglais', () => {
    const kinds = [
      { kind: 'skipped-files', count: 4 }, { kind: 'output-truncated', module: 'trivy' }, { kind: 'output-error', module: 'trivy' },
      { kind: 'ai-module-failed', module: 'vulnhuntr' }, { kind: 'sbom-fallback', module: 'grype' }, { kind: 'language-without-module' },
      { kind: 'lockfile-missing' }, { kind: 'skipped-files' }, { kind: 'output-truncated' },
      { kind: 'transitive-unresolved', module: 'osv-scanner', reason: 'offline' },
      { kind: 'interfile-partial', module: 'opengrep', reason: 'partial', rules: [] },
    ]
    for (const l of ['fr', 'en'] as const) {
      const lines = kinds.map(g => gapLine(g, l))
      expect(lines.every(x => typeof x === 'string' && x.length > 0)).toBe(true)
      expect(gapLine({ kind: 'x', category: 'sast' }, l)).toMatch(/sast/)
      expect(gapLine({ kind: 'x', module: 'm' }, l)).toMatch(/m$/)
      expect(gapLine({ kind: 'x' }, l)).toBeNull()
    }
    expect(gapLine({ kind: 'skipped-files', count: 4 }, 'fr')).toBe('4 fichier(s) non analysé(s) (taille, binaires, exclusions)')
    expect(gapLine({ kind: 'sbom-fallback', module: 'grype' }, 'en')).toBe('grype read the repository for lack of an SBOM')
    expect(gapLine({ kind: 'transitive-unresolved', module: 'osv-scanner', reason: 'failed' }, 'fr'))
      .toBe('osv-scanner : dépendances transitives non résolues (résolution en échec), dépendances déclarées seulement')
    const missed = { kind: 'witness-missed', module: 'opengrep', language: 'java', path: 'lib', cwes: ['CWE-89'], count: 1, total: 6 }
    expect(gapLine(missed, 'fr')).toBe('opengrep : 1 défaut(s) témoin(s) sur 6 non trouvé(s) en java (dossier lib)')
    expect(gapLine(missed, 'en')).toBe('opengrep: 1 of 6 planted flaw(s) not found in java (folder lib)')
    expect(gapLine({ kind: 'interfile-partial', module: 'opengrep', reason: 'failed' }, 'fr'))
      .toBe('opengrep : suivi des données entre fichiers en échec, suivi entre fonctions complet')
    expect(gapLine('texte', 'fr')).toBeNull()
  })
})

describe('vue consolidée : résultats IA non confirmés écartés (§ 3.5)', () => {
  const row = (id: string, tool: string, members?: { id: string, tool: string }[]) => ({
    id, tool, severity: 'high', status: 'new',
    group: members ? { members: members.map(m => ({ ...m, severity: 'high', status: 'new' })), tools: members.map(m => m.tool), confirmations: members.length, size: members.length } : null,
  }) as unknown as FindingRow
  const fakeDb = (bad: string[]) => {
    const calls: unknown[][] = []
    const query = async (_sql: string, params: unknown[]) => {
      calls.push(params)
      return { rows: bad.map(id => ({ id })) }
    }
    return { calls, db: { query } as never }
  }

  it('aucune ligne : aucune requête ; rien d\'IA : lignes inchangées', async () => {
    const a = fakeDb([])
    expect(await admissibleRows(a.db, [])).toEqual([])
    expect(a.calls).toHaveLength(0)
    const rows = [row('a', 'trivy')]
    expect(await admissibleRows(a.db, rows)).toBe(rows)
  })

  it('groupe mixte : outil IA retiré, problème gardé ; ligne IA seule retirée', async () => {
    const { db } = fakeDb(['ia1', 'ia2'])
    const out = await admissibleRows(db, [
      row('ia1', 'vulnhuntr', [{ id: 'ia1', tool: 'vulnhuntr' }, { id: 's1', tool: 'semgrep' }, { id: 's2', tool: 'bandit' }]),
      row('ia2', 'fraim'),
      row('ok', 'trivy', [{ id: 'ok', tool: 'trivy' }, { id: 'ok2', tool: 'osv' }]),
    ])
    expect(out).toHaveLength(2)
    expect(out[0]!.tool).toBe('semgrep')
    expect(out[0]!.group!.tools).toEqual(['bandit', 'semgrep'])
    expect(out[0]!.group!.confirmations).toBe(2)
    expect(out[0]!.group!.size).toBe(2)
    expect(out[1]!.id).toBe('ok')
  })
})
