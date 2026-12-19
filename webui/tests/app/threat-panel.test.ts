// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.1 (W2, W4, W7, W14) : panneau « menace réelle » de la fiche résultat
// (indice et facteurs, maturité, données de chaque source, sources consultées,
// maturité inconnue sans source d'exploits) et badges de la liste (exploitée
// hors KEV, exploit outillé, preuve de concept, indice de menace). 1.3.3 (W3,
// W5) : publications du CERT-FR et note du NVD.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ThreatPanel from '~/components/findings/ThreatPanel.vue'
import IntelBadges from '~/components/findings/IntelBadges.vue'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
})
afterEach(() => {
  resetApi()
  clearBody()
})
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel)
const qa = (sel: string) => [...document.body.querySelectorAll<HTMLElement>(sel)]
const ID = '11111111-2222-4333-8444-555555555555'
const SOURCES = (imported: string[]) => ['epss', 'kev', 'cvelist', 'euvd', 'exploitdb', 'metasploit-meta', 'nuclei-cves']
  .map(id => ({ id, imported_at: imported.includes(id) ? '2026-12-12T07:00:00Z' : null }))
const vuln = (id: string, p: Record<string, unknown> = {}) => ({
  vuln_id: id, epss: null, kev: false, kev_added: null, cvelist: null, euvd: null, exploitdb: null, metasploit: null, nuclei: null, ...p,
})

describe('menace réelle (fiche)', () => {
  it('indice, facteurs, maturité et données de chaque source', async () => {
    route('GET', `/api/findings/${ID}/threat`, () => ({
      maturity: 3, exploited: true, criticality: 2,
      threat: { score: 82, factors: [{ code: 'exploited', points: 45 }, { code: 'epss', points: 22 }, { code: 'critical-path', points: 10 }, { code: 'total-impact', points: 5 }] },
      vulns: [
        vuln('CVE-2026-0101', {
          cvelist: { state: 'published', cvss: 9.8, cvss_version: '3.1', cvss_by: 'adp', ssvc_exploitation: 'active', ssvc_automatable: 'no', ssvc_impact: 'total' },
          euvd: { euvd_id: 'EUVD-2026-1001', euvd_exploited: true, euvd_exploited_added: '2026-12-10' },
          exploitdb: { edb: 2 }, metasploit: { msf_exploit: 1, msf_other: 2 }, nuclei: { nuclei: 1 },
        }),
        vuln('CVE-2026-0102', { cvelist: { state: 'rejected' } }),
        vuln('GHSA-aaaa-bbbb-cccc'),
      ],
      sources: SOURCES(['epss', 'cvelist', 'euvd', 'exploitdb']),
      truncated: true,
    }))
    await mountIn(ThreatPanel, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="threat-score"]')!.textContent).toContain('Indice de menace 82')
    expect(q('[data-slot="threat-maturity"]')!.textContent).toContain('Maturité d’exploitation : Exploitée')
    expect(q('[data-slot="threat-factors"]')!.textContent!.replace(/\s+/g, ' ')).toContain('exploitation avérée +45, probabilité EPSS +22, chemin critique +10, impact technique total (SSVC) +5')
    // Identifiant inconnu de toutes les sources : non listé.
    expect(qa('[data-slot="threat-vuln"]').map(v => v.querySelector('.font-mono')!.textContent)).toEqual(['CVE-2026-0101', 'CVE-2026-0102'])
    const lines = qa('[data-slot="threat-vuln"]')[0]!.querySelectorAll<HTMLElement>('[data-line]')
    expect([...lines].map(l => l.dataset.line)).toEqual(['cvss', 'ssvc', 'euvd', 'edb', 'msf', 'nuclei'])
    const text = bodyText()
    expect(text).toContain('CVSS 3.1 : 9.8 (note de la CISA (ADP))')
    expect(text).toContain('SSVC de la CISA : exploitation active · automatisable no · impact total')
    expect(text).toContain('EUVD · EUVD-2026-1001 · exploitée depuis le')
    expect(text).toContain('Exploit-DB : 2 exploit(s) public(s)')
    expect(text).toContain('Metasploit : 1 module(s) d’exploitation, 2 d’audit')
    expect(text).toContain('Nuclei : 1 modèle(s)')
    expect(text).toContain('CVE rejetée par le programme CVE')
    expect(q('[data-slot="threat-no-source"]')).toBeNull()
    expect(q('[data-slot="threat-truncated"]')!.textContent).toContain('Seuls les 20 premiers identifiants sont détaillés')
    const sources = q('[data-slot="threat-sources"]')!.textContent!.replace(/\s+/g, ' ')
    expect(sources).toContain('EPSS (FIRST) : importée le')
    expect(sources).toContain('Metasploit : jamais importée')
    expect(text).toContain('Métadonnées seulement : aucun code d’exploit n’est téléchargé.')
  })

  it('sans source d’exploits : maturité inconnue, jamais « aucun exploit » ; anglais', async () => {
    await setLocale('en')
    route('GET', `/api/findings/${ID}/threat`, () => ({
      maturity: null, exploited: false, criticality: null, threat: { score: 3, factors: [{ code: 'epss', points: 3 }] },
      vulns: [vuln('CVE-2026-0103', { cvelist: { state: 'published', cvss: 5, cvss_version: '4.0', cvss_by: 'cna' }, euvd: { euvd_id: 'EUVD-2026-1003' } })],
      sources: SOURCES(['epss', 'cvelist']),
    }))
    await mountIn(ThreatPanel, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="threat-maturity"]')).toBeNull()
    expect(q('[data-slot="threat-no-source"]')!.textContent).toContain('No exploit source imported')
    expect(bodyText()).toContain('CVSS 4.0: 5.0 (CNA score)')
    expect(bodyText()).toContain('EUVD · EUVD-2026-1003')
    expect(bodyText()).toContain('Threat index 3')
  })

  it('source d’exploits importée, rien de connu : « aucun exploit connu » ; exploitée sans date', async () => {
    route('GET', `/api/findings/${ID}/threat`, () => ({
      maturity: 0, exploited: false, criticality: null, threat: { score: 0, factors: [] },
      vulns: [vuln('CVE-2026-0104', { euvd: { euvd_exploited: true }, cvelist: { state: 'published', ssvc_exploitation: 'poc' } })],
      sources: SOURCES(['exploitdb']),
    }))
    await mountIn(ThreatPanel, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="threat-maturity"]')!.textContent).toContain('Aucun exploit connu')
    expect(q('[data-slot="threat-factors"]')).toBeNull()
    expect(bodyText()).toContain('EUVD · exploitée')
    expect(bodyText()).toContain('exploitation poc · automatisable — · impact —')
  })

  it('aucune source ne connaît la vulnérabilité ; échec signalé', async () => {
    route('GET', `/api/findings/${ID}/threat`, () => ({ maturity: null, exploited: false, criticality: null, threat: null, vulns: [], sources: SOURCES([]) }))
    await mountIn(ThreatPanel, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="threat-unknown"]')!.textContent).toContain('Aucune source de veille ne connaît cette vulnérabilité.')
    resetApi()
    clearBody()
    route('GET', `/api/findings/${ID}/threat`, () => apiFail(500, 'E_INTERNAL'))
    await mountIn(ThreatPanel, { props: { findingId: ID } })
    await settle()
    expect(bodyText()).toContain('La menace réelle n’a pas pu être chargée.')
  })

  it('1.3.3 (W3, W5) : publications CERT-FR avec liens, note du NVD, CVE connue du seul NVD', async () => {
    route('GET', `/api/findings/${ID}/threat`, () => ({
      maturity: 3, exploited: true, criticality: null, threat: { score: 45, factors: [{ code: 'exploited', points: 45 }] },
      vulns: [
        vuln('CVE-2026-3001', {
          certfr: { refs: ['CERTFR-2026-ALE-001', 'CERTFR-2026-AVI-0101', 'pas-une-ref'], count: 3, alert: 'CERTFR-2026-ALE-001', alert_open: true },
          nvd: { status: 'analyzed', cvss: 9.8, cvss_version: '3.1' },
        }),
        vuln('CVE-2026-3002', { kev: false, nvd: { status: 'awaiting', cvss: null, cvss_version: null } }),
        vuln('CVE-2026-3003', { certfr: { refs: ['CERTFR-2026-AVI-0102'], count: 1, alert: 'CERTFR-2025-ALE-009', alert_open: false } }),
        vuln('CVE-2026-3004', { nvd: { status: 'inconnu', cvss: 5, cvss_version: '3.1' } }),
      ],
      sources: [...SOURCES(['epss']), { id: 'cert-fr', imported_at: '2026-12-12T07:00:00Z' }, { id: 'nvd-cpe', imported_at: null }],
    }))
    await mountIn(ThreatPanel, { props: { findingId: ID } })
    await settle()
    // État NVD inconnu de la console : rien n’est affiché pour cet identifiant.
    expect(qa('[data-slot="threat-vuln"]').map(v => v.querySelector('.font-mono')!.textContent)).toEqual(['CVE-2026-3001', 'CVE-2026-3002', 'CVE-2026-3003'])
    const first = qa('[data-slot="threat-vuln"]')[0]!
    expect([...first.querySelectorAll<HTMLElement>('[data-line]')].map(l => l.dataset.line)).toEqual(['certfr', 'nvd'])
    const certfr = first.querySelector<HTMLElement>('[data-line="certfr"]')!
    expect(certfr.textContent!.replace(/\s+/g, ' ')).toContain('CERT-FR : 3 publication(s) · alerte CERTFR-2026-ALE-001 en cours')
    // Seules les références valides deviennent des liens, ouverts hors de la console.
    const links = [...certfr.querySelectorAll<HTMLAnchorElement>('a')]
    expect(links.map(a => a.getAttribute('href'))).toEqual(['https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-001/', 'https://cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-0101/'])
    expect(links.every(a => a.target === '_blank' && a.rel.includes('noopener'))).toBe(true)
    expect(first.querySelector('[data-line="nvd"]')!.textContent).toContain('NVD : CVSS 3.1 9.8 · analysée')
    const text = bodyText()
    expect(text).toContain('NVD : en attente d’analyse')
    expect(text).toContain('CERT-FR : 1 publication(s) · alerte CERTFR-2025-ALE-009')
    expect(text).not.toContain('CERTFR-2025-ALE-009 en cours')
    const sources = q('[data-slot="threat-sources"]')!.textContent!.replace(/\s+/g, ' ')
    expect(sources).toContain('CERT-FR : importée le')
    expect(sources).toContain('NVD (CPE) : jamais importée')
  })
})

describe('badges de la liste (W7, W14)', () => {
  it('exploitée hors KEV, exploit outillé, indice de menace', async () => {
    const w = await mountIn(IntelBadges, { props: { epss: null, epssPercentile: null, kev: false, exploited: true, maturity: 3, threat: 75 } })
    expect(w.find('[data-testid="exploited-badge"]').text()).toBe('Exploitée')
    expect(w.find('[data-testid="maturity-badge"]').exists()).toBe(false)
    expect(w.find('[data-testid="threat-badge"]').text()).toBe('Menace 75')
    const weap = await mountIn(IntelBadges, { props: { epss: 0.2, epssPercentile: 0.9, kev: false, maturity: 2, threat: 40 } })
    expect(weap.find('[data-testid="maturity-badge"]').text()).toBe('Exploit outillé')
    expect(weap.find('[data-testid="exploited-badge"]').exists()).toBe(false)
  })

  it('KEV : pas de badge « exploitée » en double ; preuve de concept ; anglais', async () => {
    const kev = await mountIn(IntelBadges, { props: { epss: null, epssPercentile: null, kev: true, exploited: true, maturity: 3, threat: 10 } })
    expect(kev.find('[data-testid="exploited-badge"]').exists()).toBe(false)
    expect(kev.find('[data-testid="kev-badge"]').exists()).toBe(true)
    await setLocale('en')
    const poc = await mountIn(IntelBadges, { props: { epss: null, epssPercentile: null, kev: false, maturity: 1, threat: 15 } })
    expect(poc.find('[data-testid="maturity-badge"]').text()).toBe('Proof of concept')
    expect(poc.find('[data-testid="threat-badge"]').text()).toBe('Threat 15')
    const none = await mountIn(IntelBadges, { props: { epss: null, epssPercentile: null, kev: false, maturity: 0, threat: 0 } })
    expect(none.find('[data-testid="threat-badge"]').exists()).toBe(false)
    expect(none.text()).toBe('—')
  })
})
