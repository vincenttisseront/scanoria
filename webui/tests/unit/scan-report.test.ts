// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Rapport d'une analyse (§ 6.3) : résumé « En bref » sans IA, page HTML
// échappée et sans script, PDF lisible, trous de couverture en clair.

import { describe, expect, it } from 'vitest'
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
    expect(b.actions[1]).toContain('Changer les secrets')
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
