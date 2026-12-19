// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W12, W17, W20) : page Veille. Fil des avis (raisons, KEV, maturité,
// indice, chemin d'attaque, alias, composants et versions corrigées, projets),
// filtres transmis à l'API et lien d'une alerte (?q=), liste vide ; onglet
// Couverture (sources, écosystèmes sans source, composants non couverts) ;
// composants suivis (ajout, retrait) ; libellés en anglais.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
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
