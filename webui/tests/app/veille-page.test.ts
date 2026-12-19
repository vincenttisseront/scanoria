// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W12, W17, W20) : page Veille. Fil des avis (raisons, KEV, maturité,
// indice, chemin d'attaque, alias, composants et versions corrigées, projets),
// filtres transmis à l'API et lien d'une alerte (?q=), liste vide ; onglet
// Couverture (sources, écosystèmes sans source, composants non couverts) ;
// composants suivis (ajout, retrait) ; libellés en anglais. 1.3.3 (W3, W5,
// W16) : références CERT-FR, source NVD sans scanner, onglet Produits. 1.3.4
// (W6) : avis CSAF d'un avis et d'un produit, résultats déclarés non affectés.
// 1.3.6 (W19) : bases trop anciennes signalées en tête, onglet Sources (état,
// âge et seuil, origine), source de couverture trop ancienne. 1.3.6 (W18) :
// résumé de la semaine en tête du fil, avec le résumé proposé par IA.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import VeillePage from '~/pages/veille/index.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
  toastAdd.mockReset()
})
afterEach(async () => {
  resetApi()
  clearBody()
  await setLocale('fr')
})
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel)

const advisory = (p: Record<string, unknown> = {}) => ({
  key: 'CVE-2026-1001', ids: ['CVE-2026-1001', 'GHSA-xxxx-yyyy-zzzz'], title: 'Pollution de prototype', severity: 'critical',
  risk: ['exploited'], kev: true, maturity: 3, epss: 0.4, threat: 57, withdrawn: false, attack_path: true, mine: true,
  findings: 3, first_seen_at: '2026-12-10T08:00:00Z', activity_at: '2026-12-12T08:00:00Z', alerted_at: '2026-12-12T08:01:00Z',
  components: [{ ecosystem: 'npm', name: 'lodash', version: '4.17.0', fixed: ['4.17.21'] }, { ecosystem: 'npm', name: 'lodash-es', version: '4.17.0', fixed: [] }],
  projects: [{ id: '11111111-2222-4333-8444-555555555555', slug: 'portail', name: 'Portail', findings: 2, attack_path: true, owners: ['@equipe-web'] }],
  ...p,
})
const feed = (items: unknown[]) => ({ generated_at: '2026-12-12T09:00:00Z', days: 30, total: items.length, truncated: false, items })

describe('page Veille', () => {
  it('fil : avis, raisons et badges, composants et versions corrigées, projets', async () => {
    route('GET', '/api/veille', () => feed([advisory(), advisory({ key: 'MAL-2026-0001', ids: ['MAL-2026-0001'], risk: ['malicious'], kev: false, maturity: null, threat: null, attack_path: false, mine: false, alerted_at: null, withdrawn: true, components: [] })]))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    const text = bodyText()
    expect(text).toContain('Avis qui touchent nos projets sur les 30 derniers jours : 2.')
    const a = q('[data-testid="veille-advisory-CVE-2026-1001"]')!
    expect(a.textContent).toContain('Exploitée')
    expect(a.textContent).toContain('Menace 57')
    expect(a.textContent).toContain('Chemin d’attaque')
    expect(a.textContent).toContain('Me concerne')
    expect(a.textContent).toContain('Aussi : GHSA-xxxx-yyyy-zzzz')
    expect(a.textContent).toContain('npm/lodash@4.17.0')
    expect(a.textContent).toContain('→ 4.17.21')
    expect(a.textContent).toContain('aucune version corrigée')
    expect(a.textContent).toContain('Projets (1)')
    expect(a.textContent).toContain('@equipe-web')
    // KEV déjà dit par « Exploitée » : pas de badge en double.
    expect(a.querySelectorAll('[data-testid="veille-reason-exploited"]')).toHaveLength(1)
    expect(a.textContent).not.toMatch(/\bKEV\b/)
    const link = a.querySelector<HTMLAnchorElement>('a[href*="/findings"]')!
    expect(link.getAttribute('href')).toContain('q=CVE-2026-1001')
    const mal = q('[data-testid="veille-advisory-MAL-2026-0001"]')!
    expect(mal.textContent).toContain('Paquet malveillant')
    expect(mal.textContent).toContain('Avis retiré')
    expect(callsTo('GET', '/api/veille')[0]!.query).toMatchObject({ days: '30', risk: 'all', sort: 'recent', mine: 'false' })
  })

  it('lien d’une alerte (?q=) et filtres transmis à l’API ; liste vide', async () => {
    route('GET', '/api/veille', () => feed([]))
    await mountIn(VeillePage, { route: '/veille?q=CVE-2026-1004&risk=high&mine=true&days=90&sort=risk' })
    await settle()
    expect(callsTo('GET', '/api/veille')[0]!.query).toMatchObject({ q: 'CVE-2026-1004', risk: 'high', mine: 'true', days: '90', sort: 'risk' })
    expect(q('[data-testid="veille-empty"]')!.textContent).toContain('Aucun avis ne touche un projet sur cette période.')
    // Recherche trop courte : non transmise.
    const input = q('[data-testid="veille-q"] input') ?? q('input[data-testid="veille-q"]')
    ;(input as HTMLInputElement).value = 'x'
    input!.dispatchEvent(new Event('input', { bubbles: true }))
    await click(button('Actualiser'))
    expect(callsTo('GET', '/api/veille').at(-1)!.query.q).toBeUndefined()
  })

  it('couverture : sources, écosystèmes sans source, composants non couverts', async () => {
    route('GET', '/api/veille/coverage', () => ({
      generated_at: '2026-12-12T09:00:00Z',
      sources: [
        { id: 'osv', scanner: 'osv-scanner', feed: 'osv-db', scanner_active: true, feed_status: 'stale', updated_at: '2026-12-12T06:00:00Z', active: true, types: ['npm'] },
        { id: 'trivy', scanner: 'trivy', feed: 'trivy-db', scanner_active: false, feed_status: null, updated_at: null, active: false, types: [] },
      ],
      totals: { components: 3, covered: 2, uncovered: 1 },
      ecosystems: [{ type: 'npm', components: 2, projects: 2, sources: ['osv'] }, { type: 'hackage', components: 1, projects: 1, sources: [] }],
      uncovered: { total: 1, items: [{ purl: 'pkg:hackage/aeson@2.1.0', ecosystem: 'hackage', name: 'aeson', version: '2.1.0', projects: [{ id: 'p', name: 'API' }] }] },
      projects: [],
    }))
    await mountIn(VeillePage, { route: '/veille?tab=coverage' })
    await settle()
    expect(callsTo('GET', '/api/veille')).toHaveLength(0)
    const text = bodyText()
    expect(text).toContain('3 composants dans les derniers SBOM : 2 couverts par au moins une source, 1 sans aucune source.')
    expect(q('[data-testid="veille-source-osv"]')!.textContent).toContain('base osv-db : ancienne')
    expect(q('[data-testid="veille-source-trivy"]')!.textContent).toContain('module trivy absent ou inactif')
    expect(q('[data-testid="veille-eco-hackage"]')!.textContent).toContain('Aucune source')
    expect(q('[data-testid="veille-eco-npm"]')!.textContent).toContain('OSV')
    expect(text).toContain('Composants non couverts (1)')
    expect(text).toContain('pkg:hackage/aeson@2.1.0')
  })

  it('composants suivis : ajout puis retrait', async () => {
    let items: { id: string, kind: string, ecosystem: string | null, name: string, created_at: string }[] = []
    route('GET', '/api/veille/watches', () => ({ items }))
    route('POST', '/api/veille/watches', (_e, body) => {
      const b = body as { kind: string, ecosystem: string | null, name: string }
      const w = { id: 'w1', kind: b.kind, ecosystem: b.ecosystem, name: b.name.toLowerCase(), created_at: '2026-12-12T09:00:00Z' }
      items = [w]
      return w
    })
    route('DELETE', '/api/veille/watches/w1', () => {
      items = []
      return { ok: true }
    })
    await mountIn(VeillePage, { route: '/veille?tab=watches' })
    await settle()
    expect(q('[data-testid="veille-watches-empty"]')!.textContent).toContain('Aucun composant suivi.')
    expect(button('Suivre').disabled).toBe(true)
    const input = (q('[data-testid="veille-watch-name"] input') ?? q('input[data-testid="veille-watch-name"]')) as HTMLInputElement
    input.value = 'Lodash'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await settle()
    await click(button('Suivre'))
    expect(callsTo('POST', '/api/veille/watches')[0]!.body).toEqual({ kind: 'component', ecosystem: null, name: 'Lodash' })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Suivi ajouté' }))
    expect(q('[data-testid="veille-watch-lodash"]')!.textContent).toContain('Composant')
    await click(button('Ne plus suivre'))
    expect(callsTo('DELETE', '/api/veille/watches/w1')).toHaveLength(1)
    expect(q('[data-testid="veille-watch-lodash"]')).toBeNull()
  })

  it('1.3.3 (W5, W3) : références CERT-FR d’un avis, source NVD sans scanner', async () => {
    route('GET', '/api/veille', () => feed([advisory({ certfr: ['CERTFR-2026-ALE-001', 'CERTFR-2026-AVI-0101'] })]))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    const refs = q('[data-testid="veille-certfr"]')!
    expect(refs.textContent!.replace(/\s+/g, ' ')).toContain('CERT-FR : CERTFR-2026-ALE-001, CERTFR-2026-AVI-0101')
    expect([...refs.querySelectorAll('a')].map(a => a.getAttribute('href'))).toEqual(['https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-001/', 'https://cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-0101/'])
    resetApi()
    clearBody()
    route('GET', '/api/veille/coverage', () => ({
      generated_at: '2026-12-12T09:00:00Z',
      sources: [{ id: 'nvd', scanner: null, feed: 'nvd-cpe', scanner_active: true, feed_status: 'ok', updated_at: '2026-12-12T06:00:00Z', active: true, types: ['generic-cpe'] }],
      totals: { components: 1, covered: 1, uncovered: 0 },
      ecosystems: [{ type: 'generic-cpe', components: 1, projects: 1, sources: ['nvd'] }],
      uncovered: { total: 0, items: [] },
      projects: [],
    }))
    await mountIn(VeillePage, { route: '/veille?tab=coverage' })
    await settle()
    const nvd = q('[data-testid="veille-source-nvd"]')!.textContent!
    expect(nvd).toContain('NVD (CPE)')
    expect(nvd).not.toContain('module')
    expect(q('[data-testid="veille-eco-generic-cpe"]')!.textContent).toContain('NVD (CPE)')
  })

  it('1.3.4 (W6) : avis CSAF (liens https seulement), résultats déclarés non affectés par l’éditeur', async () => {
    route('GET', '/api/veille', () => feed([advisory({
      csaf: [{ publisher: 'Éditeur A', id: 'EA-1', url: 'https://a.exemple.test/ea-1.json' }, { publisher: 'Éditeur B', id: 'EB-1', url: 'javascript:alert(1)' }],
      vendor_not_affected: 2,
    }), advisory({ key: 'CVE-2026-1002', ids: ['CVE-2026-1002'], csaf: [], vendor_not_affected: 0 })]))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    const refs = document.body.querySelectorAll<HTMLElement>('[data-testid="veille-csaf"]')
    expect(refs).toHaveLength(1)
    expect(refs[0]!.textContent!.replace(/\s+/g, ' ')).toContain('Avis des éditeurs (CSAF) : Éditeur A EA-1, Éditeur B EB-1')
    expect([...refs[0]!.querySelectorAll('a')].map(a => a.getAttribute('href'))).toEqual(['https://a.exemple.test/ea-1.json'])
    const na = document.body.querySelectorAll<HTMLElement>('[data-testid="veille-vendor-na"]')
    expect(na).toHaveLength(1)
    expect(na[0]!.textContent).toContain('Déclaré non affecté par l’éditeur pour 2 résultat(s) sur 3')
    resetApi()
    clearBody()
    route('GET', '/api/veille/products', () => ({ items: [{
      id: 'd1', project_id: null, vendor: 'editeur_a', product: 'serveur_web', version: '2.4.1', label: 'Serveur web', suggested_from: null,
      created_at: '2026-12-12T09:00:00Z', nvd: { matched: 0, items: [] }, nvd_known: 0, certfr: [],
      csaf: [{ url: 'https://a.exemple.test/ea-1.json', publisher: 'Éditeur A', doc_id: 'EA-1', title: 'Avis EA-1', released_on: '2026-12-09' }],
    }] }))
    route('GET', '/api/veille/products/suggestions', () => ({ items: [] }))
    await mountIn(VeillePage, { route: '/veille?tab=products' })
    await settle()
    const block = q('[data-testid="veille-product-serveur_web"] [data-slot="csaf"]')!
    expect(block.textContent).toContain('Avis CSAF des éditeurs qui citent ce produit (CPE) :')
    expect(block.querySelector('a')!.getAttribute('href')).toBe('https://a.exemple.test/ea-1.json')
    expect(block.querySelector('li')!.textContent!.replace(/\s+/g, ' ')).toContain('Éditeur A · EA-1')
  })

  it('1.3.3 (W16) : produits de l’appliance, propositions, déclaration et retrait (administrateur)', async () => {
    setUser('admin')
    let items: Record<string, unknown>[] = [{
      id: 'd1', project_id: null, vendor: 'postgresql', product: 'postgresql', version: '16.4', label: 'PostgreSQL', suggested_from: 'appliance',
      created_at: '2026-12-12T09:00:00Z', nvd: { matched: 3, items: [{ vuln_id: 'CVE-2026-2001', cvss: 8.8, severity: 'high' }, { vuln_id: 'CVE-2026-2002', cvss: null, severity: 'medium' }] },
      nvd_known: 9, certfr: [{ ref: 'CERTFR-2026-AVI-0201', kind: 'avis', title: 'Vulnérabilité dans PostgreSQL', revised_on: '2026-12-01', closed_on: null }],
    }, {
      id: 'd2', project_id: null, vendor: 'f5', product: 'nginx', version: null, label: 'nginx', suggested_from: null,
      created_at: '2026-12-12T09:00:00Z', nvd: null, nvd_known: 4, certfr: [],
    }]
    route('GET', '/api/veille/products', () => ({ items }))
    route('GET', '/api/veille/products/suggestions', () => ({ items: [{ vendor: 'ollama', product: 'ollama', version: null, label: 'Ollama', suggested_from: 'appliance' }] }))
    route('GET', '/api/projects', () => ({ items: [{ id: '11111111-2222-4333-8444-555555555555', name: 'Portail' }] }))
    route('POST', '/api/veille/products', (_e, body) => {
      const b = body as Record<string, unknown>
      items = [...items, { ...b, id: 'd3', created_at: '2026-12-12T10:00:00Z', nvd: { matched: 0, items: [] }, nvd_known: 0, certfr: [] }]
      return items.at(-1)
    })
    route('DELETE', '/api/veille/products/d2', () => {
      items = items.filter(i => i.id !== 'd2')
      return { ok: true }
    })
    await mountIn(VeillePage, { route: '/veille?tab=products' })
    await settle()
    expect(callsTo('GET', '/api/veille')).toHaveLength(0)
    expect(callsTo('GET', '/api/veille/products')[0]!.query).toEqual({})
    const pg = q('[data-testid="veille-product-postgresql"]')!
    expect(pg.textContent!.replace(/\s+/g, ' ')).toContain('3 CVE du NVD pour cette version : CVE-2026-2001 (8.8), CVE-2026-2002 (sans note) et 1 autre(s)')
    expect(pg.querySelector('[data-slot="certfr"] a')!.getAttribute('href')).toBe('https://cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-0201/')
    expect(pg.querySelector('[data-slot="certfr"] li')!.textContent!.replace(/\s+/g, ' ').trim()).toBe('CERTFR-2026-AVI-0201 · Vulnérabilité dans PostgreSQL · 1 déc. 2026')
    const ng = q('[data-testid="veille-product-nginx"]')!
    expect(ng.querySelector('[data-slot="no-version"]')!.textContent).toContain('version à saisir')
    expect(ng.querySelector('[data-slot="nvd-known"]')!.textContent).toContain('4 CVE connues du NVD pour ce produit, toutes versions')
    // Une proposition remplit le formulaire ; la version manque, la déclaration reste possible.
    expect(button('Déclarer').disabled).toBe(true)
    await click(q('[data-testid="veille-suggestion-ollama"]')!)
    const version = (q('[data-testid="veille-product-version"] input') ?? q('input[data-testid="veille-product-version"]')) as HTMLInputElement
    expect(version.value).toBe('')
    version.value = '0.13.1'
    version.dispatchEvent(new Event('input', { bubbles: true }))
    await settle()
    await click(button('Déclarer'))
    expect(callsTo('POST', '/api/veille/products')[0]!.body).toEqual({ project_id: null, vendor: 'ollama', product: 'ollama', version: '0.13.1', label: 'Ollama', suggested_from: 'appliance' })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Produit déclaré' }))
    expect(q('[data-testid="veille-product-ollama"]')).not.toBeNull()
    // Retrait par la modale de la console.
    await click(q('[data-testid="veille-product-remove-nginx"]')!)
    expect(bodyText()).toContain('nginx ne sera plus surveillé.')
    expect(callsTo('DELETE', '/api/veille/products/d2')).toHaveLength(0)
    await click(button('Retirer'))
    expect(callsTo('DELETE', '/api/veille/products/d2')).toHaveLength(1)
    expect(q('[data-testid="veille-product-nginx"]')).toBeNull()
  })

  it('1.3.3 (W16) : un opérateur ne déclare rien pour l’appliance, mais pour un projet', async () => {
    setUser('operator')
    const PID = '11111111-2222-4333-8444-555555555555'
    route('GET', '/api/veille/products', () => ({ items: [] }))
    route('GET', '/api/veille/products/suggestions', () => ({ items: [{ vendor: 'python', product: 'python', version: '3.12', label: 'Python', suggested_from: 'language:python' }] }))
    route('GET', '/api/projects', () => ({ items: [] }))
    await mountIn(VeillePage, { route: '/veille?tab=products' })
    await settle()
    expect(q('[data-testid="veille-products-empty"]')!.textContent).toContain('Aucun produit déclaré.')
    expect(q('[data-testid="veille-product-form"]')).toBeNull()
    expect(q('[data-testid="veille-suggestion-python"]')).toBeNull()
    resetApi()
    clearBody()
    route('GET', '/api/veille/products', () => ({ items: [] }))
    route('GET', '/api/veille/products/suggestions', () => ({ items: [{ vendor: 'python', product: 'python', version: '3.12', label: 'Python', suggested_from: 'language:python' }] }))
    route('GET', '/api/veille', () => feed([]))
    route('POST', '/api/veille/products', () => ({ id: 'd9' }))
    await mountIn(VeillePage, { route: `/veille?tab=products&project_id=${PID}` })
    await settle()
    expect(q('[data-testid="veille-products-scope"]')).toBeNull()
    expect(callsTo('GET', '/api/veille/products/suggestions')[0]!.query).toEqual({ project_id: PID })
    expect(q('[data-testid="veille-suggestion-python"]')!.getAttribute('title')).toBe('Proposé d’après le langage détecté python')
    await click(q('[data-testid="veille-suggestion-python"]')!)
    await click(button('Déclarer'))
    expect(callsTo('POST', '/api/veille/products')[0]!.body).toEqual({ project_id: PID, vendor: 'python', product: 'python', version: '3.12', label: 'Python', suggested_from: 'language:python' })
  })

  it('sources : bases trop anciennes signalées en tête, onglet Sources', async () => {
    const db = (id: string, p: Record<string, unknown> = {}) => ({
      id, name: `Base ${id}`, watch: true, installed: true, status: 'ok', updated_at: '2026-12-12T06:00:00Z', age_days: 1, max_age_days: 7,
      fresh: true, origin: 'download', license: 'CC0-1.0', ...p,
    })
    route('GET', '/api/veille', () => feed([]))
    route('GET', '/api/veille/sources', () => ({
      generated_at: '2026-12-13T09:00:00Z',
      sources: [
        db('osv-db', { origin: 'bundle' }),
        db('kev', { age_days: 9, fresh: false, status: 'stale' }),
        db('eol', { status: 'missing', updated_at: null, age_days: null, fresh: false, origin: null }),
        db('csaf', { installed: false, status: null, updated_at: null, age_days: null, fresh: false, origin: null, name: 'CSAF' }),
      ],
      stale: ['kev', 'eol'],
      offline: true,
    }))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    const banner = q('[data-testid="veille-sources-stale"]')!
    expect(banner.textContent).toContain('Bases de veille trop anciennes : Base kev, Base eol')
    await click(button('Voir les sources'))
    await settle()
    expect(q('[data-testid="veille-sources"]')).not.toBeNull()
    expect(q('[data-testid="veille-db-osv-db"]')!.textContent).toContain('À jour')
    expect(q('[data-testid="veille-db-osv-db"]')!.textContent).toContain('Lot hors ligne ou miroir')
    expect(q('[data-testid="veille-db-kev"]')!.textContent).toContain('Trop ancienne')
    expect(q('[data-testid="veille-db-kev"]')!.textContent).toContain('9 j (seuil 7 j)')
    expect(q('[data-testid="veille-db-eol"]')!.textContent).toContain('Sans données')
    expect(q('[data-testid="veille-db-csaf"]')).toBeNull()
    expect(q('[data-testid="veille-sources-others"]')!.textContent).toContain('CSAF')
  })

  it('couverture : source dont la base est plus vieille que son seuil', async () => {
    route('GET', '/api/veille/sources', () => ({ generated_at: '2026-12-13T09:00:00Z', sources: [], stale: [], offline: false }))
    route('GET', '/api/veille/coverage', () => ({
      generated_at: '2026-12-13T09:00:00Z',
      sources: [{ id: 'osv', scanner: 'osv-scanner', feed: 'osv-db', scanner_active: true, feed_status: 'ok', updated_at: '2026-12-01T06:00:00Z', age_days: 12, max_age_days: 7, fresh: false, active: false, types: [] }],
      totals: { components: 1, covered: 0, uncovered: 1 },
      ecosystems: [{ type: 'npm', components: 1, projects: 1, sources: [] }],
      uncovered: { total: 1, items: [] },
      projects: [],
    }))
    await mountIn(VeillePage, { route: '/veille?tab=coverage' })
    await settle()
    expect(q('[data-testid="veille-sources-stale"]')).toBeNull()
    expect(q('[data-testid="veille-source-osv"]')!.textContent).toContain('trop ancienne')
  })

  it('1.3.6 (W18) : résumé de la semaine en tête du fil, faits sans IA et résumé proposé par IA', async () => {
    const id = '00000000-0000-4000-8000-000000000031'
    route('GET', '/api/veille', () => feed([]))
    route('GET', '/api/veille/digest', () => ({
      digest: {
        id, week: '2026-W50', period_start: '2026-12-07T06:00:00Z', period_end: '2026-12-14T06:00:00Z', status: 'sent', created_at: '2026-12-14T06:01:00Z',
        summary: null, summary_pending: false,
        data: {
          schema: 'scanoria-veille-digest/1', week: '2026-W50', period_start: '2026-12-07T06:00:00Z', period_end: '2026-12-14T06:00:00Z', truncated: false,
          facts: { advisories_new: 2, advisories_new_high_risk: 1, projects_touched: 1, alerts: 1, alerts_by_reason: { malicious: 0, exploited: 1, weaponized: 0 }, fixed: 3, fixed_advisories: 2, open_advisories: 5, open_high_risk: 1, withdrawn: 0, stale_sources: ['KEV'] },
          top: [{ key: 'CVE-2026-3001', title: 'Pollution de prototype', severity: 'high', risk: ['exploited'], kev: true, maturity: 3, threat: 90, project_count: 1, projects: [{ slug: 'portail', name: 'Portail' }], components: ['npm/fusion@2.4.0'] }],
        },
      },
    }))
    route('GET', '/api/ai/output', () => ({
      enabled: true, opt_out: false,
      task: { id: 't-1', status: 'done', locale: 'fr', error: null, model: 'modele:7b', model_digest: 'a'.repeat(64), generated_at: '2026-12-14T06:05:00Z', feedback: null,
        output: { headline: 'Une faille exploitée touche Portail.', week_summary: 'CVE-2026-3001 est exploitée.', actions: ['Mettre à jour fusion.'] } },
    }))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    const card = q('[data-testid="veille-digest"]')!
    expect(card.textContent).toContain('Résumé de la semaine 2026-W50')
    expect(q('[data-testid="veille-digest-advisories_new"]')!.textContent).toContain('2')
    expect(q('[data-testid="veille-digest-stale"]')!.textContent).toContain('KEV')
    expect(q('[data-testid="veille-digest-advisory-CVE-2026-3001"]')!.textContent).toContain('Exploitée')
    expect(q('[data-testid="veille-digest-advisory-CVE-2026-3001"]')!.textContent).toContain('1 projet(s) : Portail')
    expect(q('[data-testid="veille-digest-ai"]')!.textContent).toContain('Une faille exploitée touche Portail.')
    expect(card.textContent).toContain('modele:7b')
    expect(callsTo('GET', '/api/ai/output')[0]!.query).toMatchObject({ kind: 'summarize-veille', subject_id: id })
  })

  it('1.3.6 (W18) : aucun résumé avant la première semaine', async () => {
    route('GET', '/api/veille', () => feed([]))
    route('GET', '/api/veille/digest', () => ({ digest: null }))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    expect(q('[data-testid="veille-digest"]')).toBeNull()
  })

  it('1.3.5 (W10) : notes de version amont, mots-clés, projets en retard, liens github.com seulement', async () => {
    const P = (p: Record<string, unknown>) => ({ id: '11111111-2222-4333-8444-555555555555', slug: 'portail', name: 'Portail', component: 'npm/fusion', versions: ['2.4.0'], behind: true, ...p })
    const rel = (p: Record<string, unknown>) => ({
      repo: 'github.com/exemple/fusion', tag: 'v2.4.1', subject: null, title: 'v2.4.1', url: 'https://github.com/exemple/fusion/releases/tag/v2.4.1',
      published_at: '2026-12-10T08:00:00Z', keywords: ['security', 'mot-inconnu'], advisory_ids: ['GHSA-2222-3333-4444'], excerpt: 'Corrige une XSS.',
      projects: [P({}), P({ id: '21111111-2222-4333-8444-555555555555', name: 'Intranet', behind: null, versions: [] }), P({ id: '31111111-2222-4333-8444-555555555555', name: 'Outil', behind: false })],
      ...p,
    })
    route('GET', '/api/veille/upstream', () => ({ generated_at: '2026-12-12T09:00:00Z', days: 90, truncated: true, items: [
      rel({}),
      rel({ tag: 'v3.0.0', title: 'v3.0.0', url: 'http://exemple.test/x', excerpt: '', projects: [P({ behind: false })] }),
    ] }))
    await mountIn(VeillePage, { route: '/veille?tab=upstream' })
    await settle()
    const a = q('[data-testid="veille-upstream-github.com/exemple/fusion@v2.4.1"]')!
    expect(a.textContent).toContain('exemple/fusion')
    expect(a.textContent).toContain('sécurité')
    expect(a.textContent).toContain('mot-inconnu')
    expect(a.textContent).toContain('GHSA-2222-3333-4444')
    expect(a.textContent).toContain('Corrige une XSS.')
    expect(a.textContent).toContain('1 projet(s) utilisent une version publiée avant cette release.')
    expect(a.textContent).toContain('version plus ancienne')
    expect(a.textContent).toContain('date de la version inconnue')
    expect(a.textContent).toContain('npm/fusion@2.4.0')
    expect(a.querySelector<HTMLAnchorElement>('a[target="_blank"]')!.getAttribute('rel')).toContain('noopener')
    const b = q('[data-testid="veille-upstream-github.com/exemple/fusion@v3.0.0"]')!
    expect(b.textContent).toContain('Aucun projet n’utilise une version connue comme plus ancienne.')
    expect(b.querySelector('a[target="_blank"]')).toBeNull()
    expect(bodyText()).toContain('Liste limitée aux releases les plus récentes.')
    expect(callsTo('GET', '/api/veille/upstream')[0]!.query).toMatchObject({ days: '90' })
  })

  it('1.3.5 (W10) : notes de version amont, liste vide puis erreur', async () => {
    let fail = false
    route('GET', '/api/veille/upstream', () => {
      if (fail) apiFail(500, 'E_PANNE')
      return { generated_at: '2026-12-12T09:00:00Z', days: 90, truncated: false, items: [] }
    })
    await mountIn(VeillePage, { route: '/veille?tab=upstream' })
    await settle()
    expect(q('[data-testid="veille-upstream-empty"]')!.textContent).toContain('Aucune release amont récente ne parle de sécurité.')
    clearBody()
    fail = true
    await mountIn(VeillePage, { route: '/veille?tab=upstream' })
    await settle()
    expect(q('[data-testid="veille-upstream-empty"]')).toBeNull()
    expect(callsTo('GET', '/api/veille/upstream').length).toBeGreaterThanOrEqual(2)
  })

  it('en anglais', async () => {
    await setLocale('en')
    route('GET', '/api/veille', () => feed([advisory({ risk: ['weaponized'], kev: false, maturity: 2 })]))
    await mountIn(VeillePage, { route: '/veille' })
    await settle()
    const text = bodyText()
    expect(text).toContain('Vulnerability watch')
    expect(text).toContain('Advisories affecting our projects over the last 30 days: 1.')
    expect(text).toContain('Weaponized exploit')
    expect(text).toContain('Watched components')
  })
})
