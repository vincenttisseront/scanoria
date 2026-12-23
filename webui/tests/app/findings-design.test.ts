// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.7 : refonte de la page Résultats. Synthèse par gravité cliquable, barre
// de filtres compacte avec « Plus de filtres », puces des filtres actifs,
// tableau aligné (titre au clavier, emplacement sous le titre), état vide.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { getQuery } from 'h3'
import { apiFail, bodyText, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import FindingsPage from '~/pages/findings/index.vue'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const P1 = '11111111-1111-4111-8111-111111111111'
const P2 = '22222222-2222-4222-8222-222222222222'
const F1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const ROW = {
  id: F1, project_id: P1, project_slug: 'demo', project_name: 'Démo', fingerprint: 'f'.repeat(64), tool: 'trivy', rule_id: 'CVE-2026-1',
  category: 'sca', severity: 'high', native_severity: 'HIGH', title: 'Un titre très long qui doit tenir sur deux lignes au plus',
  path: null, start_line: null, vuln_ids: ['CVE-2026-1'], package: { ecosystem: 'npm', name: 'tar', version: '6.1.11', fixed: [] },
  malicious: false, secret_type: null, secret_state: null, status: 'new', status_until: null, is_new: false,
  first_seen_at: '2026-12-01T08:00:00Z', updated_at: '2026-12-01T08:00:00Z',
  group: { confirmations: 2, tools: ['osv-scanner', 'trivy'], members: [] },
}
const SUMMARY = { projects: [
  { project_id: P1, project_slug: 'demo', project_name: 'Démo', open: 6, critical: 1, high: 3, medium: 2, low: 0, info: 0, secrets_to_revoke: 0, malicious: 0 },
  { project_id: P2, project_slug: 'autre', project_name: 'Autre', open: 2, critical: 0, high: 1, medium: 0, low: 1, info: 0, secrets_to_revoke: 0, malicious: 0 },
] }
const waitDebounce = async () => {
  await new Promise(r => setTimeout(r, 350))
  await settle()
}
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel)
type Vm = { filters: Record<string, unknown> }

function routes(items: unknown[] = [ROW]) {
  route('GET', '/api/findings', () => ({ items, total: items.length }))
  route('GET', '/api/findings/summary', () => SUMMARY)
  route('GET', `/api/findings/${F1}`, () => ({ ...ROW, message: null, end_line: null, snippet: null, cwe: [], status_reason: null, status_by: null,
    status_at: null, secret_state_by: null, secret_state_at: null, first_commit: null, last_commit: null, accepted_expired: false, revoke_pending_days: null, scans: [] }))
}

describe('page Résultats (1.1.7)', () => {
  it('synthèse par gravité : totaux de tous les projets, un clic filtre, un second retire le filtre', async () => {
    setUser('viewer')
    routes()
    const w = await mountIn(FindingsPage)
    await settle()
    expect(q('[data-testid="severity-summary"]')!.textContent).toContain('8 ouverts, tous outils confondus')
    expect(q('[data-testid="summary-high"]')!.textContent).toContain('4')
    const high = q('[data-testid="summary-high"]')!
    expect(high.getAttribute('aria-pressed')).toBe('false')
    await click(high)
    await waitDebounce()
    expect((w.vm as unknown as Vm).filters.severity).toBe('high')
    expect(callsTo('GET', '/api/findings').at(-1)!.query).toMatchObject({ severity: 'high' })
    expect(q('[data-testid="summary-high"]')!.getAttribute('aria-pressed')).toBe('true')
    expect(q('[data-testid="chip-severity"]')!.textContent).toContain('Gravité : Haute')
    await click(q('[data-testid="summary-high"]')!)
    await waitDebounce()
    expect((w.vm as unknown as Vm).filters.severity).toBe('all')
    expect(q('[data-testid="chip-severity"]')).toBeNull()
  })

  it('synthèse limitée au projet choisi', async () => {
    setUser('viewer')
    routes()
    await mountIn(FindingsPage, { route: `/findings?project_id=${P2}` })
    await settle()
    expect(q('[data-testid="severity-summary"]')!.textContent).toContain('2 ouverts')
    expect(q('[data-testid="chip-project_id"]')!.textContent).toContain('Projet : Autre')
    expect(q('[data-testid="by-project"]')).toBeNull()
  })

  it('« Plus de filtres » fermé par défaut, ouvert quand un filtre secondaire vient de l’adresse', async () => {
    setUser('viewer')
    routes()
    await mountIn(FindingsPage)
    await settle()
    const panel = q('[data-testid="more-filters-panel"]')!
    expect(panel.style.display).toBe('none')
    const toggle = q('[data-testid="more-filters"]')!
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    await click(toggle)
    expect(q('[data-testid="more-filters-panel"]')!.style.display).toBe('')
    expect(q('[data-testid="more-filters"]')!.textContent).toContain('Moins de filtres')
    clearBody()

    await mountIn(FindingsPage, { route: '/findings?kev=true&secret=true&grouped=false' })
    await settle()
    expect(q('[data-testid="more-filters-panel"]')!.style.display).toBe('')
    expect(q('[data-testid="more-filters"]')!.textContent).toContain('3')
  })

  it('puces des filtres actifs : chacune se retire seule, « Effacer les filtres » les retire toutes', async () => {
    setUser('viewer')
    routes()
    const w = await mountIn(FindingsPage, { route: `/findings?q=tar&tool=trivy&is_new=true&malicious=true&mine=true&owner=alice&epss_min=0.1&kev=true&grouped=false&category=sca&origin=external&status=fixed&scan_id=${P2}` })
    await settle()
    const chips = q('[data-testid="active-filters"]')!.textContent!
    for (const s of ['« tar »', 'Outil : trivy', 'Nouveaux seulement', 'Paquets malveillants', 'Mes résultats', 'alice', 'EPSS ≥ 10 %', 'KEV', 'Résultats recoupés séparés', 'Catégorie : Dépendances', 'Statut : Corrigé', 'Une analyse'])
      expect(chips).toContain(s)
    await click(q('[data-testid="chip-tool"] button')!)
    await waitDebounce()
    expect((w.vm as unknown as Vm).filters.tool).toBe('')
    expect(q('[data-testid="chip-tool"]')).toBeNull()
    for (const key of ['q', 'is_new', 'malicious', 'mine', 'epss_min', 'kev', 'grouped', 'category', 'origin', 'status', 'scan_id']) {
      await click(q(`[data-testid="chip-${key}"] button`)!)
    }
    await click(q('[data-testid="filter-owner"] button')!)
    await waitDebounce()
    expect(q('[data-testid="active-filters"]')).toBeNull()
    expect(callsTo('GET', '/api/findings').at(-1)!.query).toEqual({ limit: '50', offset: '0', view: 'todo', grouped: 'true', by_package: 'true' })
  })

  it('tableau : titre entier en info-bulle, emplacement sous le titre, recoupement compact, ouverture au clavier', async () => {
    setUser('viewer')
    routes()
    await mountIn(FindingsPage)
    await settle()
    const title = q('[data-testid="finding-title"]')!
    expect(title.tagName).toBe('BUTTON')
    expect(title.getAttribute('title')).toBe(ROW.title)
    expect(title.className).toContain('line-clamp-2')
    const row = q('tbody tr')!.textContent!
    expect(row).toContain('tar@6.1.11')
    expect(row).toContain('Démo')
    expect(q('[data-testid="correlation-badge"]')!.textContent).toContain('Confirmé par 2 outils')
    await click(title)
    await settle()
    expect(bodyText()).toContain('Détail du résultat')
  })

  it('état vide : message et bouton d’effacement quand des filtres sont posés, message rassurant sinon', async () => {
    setUser('viewer')
    routes([])
    await mountIn(FindingsPage, { route: '/findings?secret=true' })
    await settle()
    expect(q('[data-testid="findings-empty"]')!.textContent).toContain('Aucun résultat ne correspond à ces filtres')
    clearBody()
    await mountIn(FindingsPage, { route: '/findings' })
    await settle()
    expect(q('[data-testid="findings-empty"]')!.textContent).toContain('rien à traiter')
  })

  it('vue par projet repliée, dépliable, et un projet choisi filtre la liste', async () => {
    setUser('viewer')
    routes()
    const w = await mountIn(FindingsPage)
    await settle()
    const toggle = q('[data-testid="by-project"] button')!
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    await click(toggle)
    expect(q('#findings-by-project')!.style.display).toBe('')
    expect(q('#findings-by-project')!.textContent).toContain('Haute 3')
    const autre = Array.from(document.body.querySelectorAll<HTMLElement>('#findings-by-project button')).find(b => b.textContent?.includes('Autre'))!
    await click(autre)
    await waitDebounce()
    expect((w.vm as unknown as Vm).filters.project_id).toBe(P2)
  })

  it('1.4.9 : « À corriger » par défaut, masqués comptés par raison, chaque raison s’ouvre d’un clic', async () => {
    setUser('viewer')
    routes()
    route('GET', '/api/findings', event => (getQuery(event).view === 'todo'
      ? { items: [ROW], total: 1, masked: { 'annotated': 32, 'awaiting-fix': 2, 'minor': 0, 'closed': 5 } }
      : { items: [{ ...ROW, mask_reason: 'annotated' }], total: 32, masked: {} }))
    const w = await mountIn(FindingsPage)
    await settle()
    const last = () => callsTo('GET', '/api/findings').at(-1)!.query
    expect(last()).toMatchObject({ view: 'todo' })
    expect(last()).not.toHaveProperty('status')
    expect(q('[data-testid="masked"]')!.textContent).toContain('39 masqué(s)')
    expect(q('[data-testid="masked-minor"]')).toBeNull()
    expect(q('[data-testid="mask-reason"]')).toBeNull()
    await click(q('[data-testid="masked-annotated"]')!)
    await waitDebounce()
    expect(last()).toMatchObject({ view: 'annotated' })
    expect(q('[data-testid="chip-status"]')!.textContent).toContain('Annotés dans le code')
    expect(q('[data-testid="mask-reason"]')!.textContent).toContain('Annotés dans le code')
    expect(q('[data-testid="masked"]')).toBeNull()
    await click(q('[data-testid="chip-status"] button')!)
    await waitDebounce()
    expect(last()).toMatchObject({ view: 'todo' })
    await click(q('[data-testid="masked-all"]')!)
    await waitDebounce()
    expect(last()).toMatchObject({ view: 'all' })
    ;(w.vm as unknown as Vm).filters.status = 'open'
    await waitDebounce()
    expect(last()).toMatchObject({ status: 'new,confirmed' })
    expect(q('[data-testid="chip-status"]')!.textContent).toContain('Nouveau, Confirmé')
  })

  it('1.1.26 : résultats de tests masqués comptés, affichés d’un clic, puce pour revenir', async () => {
    setUser('viewer')
    routes()
    route('GET', '/api/findings', event => (getQuery(event).tests === 'only' ? { items: [ROW], total: 1, tests_hidden: 0 } : { items: [ROW], total: 1, tests_hidden: 9044 }))
    const w = await mountIn(FindingsPage)
    await settle()
    expect(callsTo('GET', '/api/findings').at(-1)!.query).not.toHaveProperty('tests')
    expect(q('[data-testid="tests-hidden"]')!.textContent).toContain('9044 résultat(s) de tests masqué(s)')
    await click(q('[data-testid="tests-show"]')!)
    await waitDebounce()
    expect(callsTo('GET', '/api/findings').at(-1)!.query).toMatchObject({ tests: 'show' })
    expect(q('[data-testid="chip-tests"]')!.textContent).toContain('Tests compris')
    ;(w.vm as unknown as Vm).filters.tests = 'hide'
    await waitDebounce()
    await click(q('[data-testid="tests-only"]')!)
    await waitDebounce()
    expect(callsTo('GET', '/api/findings').at(-1)!.query).toMatchObject({ tests: 'only' })
    expect(q('[data-testid="tests-hidden"]')).toBeNull()
    expect(q('[data-testid="chip-tests"]')!.textContent).toContain('Résultats de tests seulement')
    await click(q('[data-testid="chip-tests"] button') ?? q('[data-testid="chip-tests"]')!)
    await waitDebounce()
    expect((w.vm as unknown as Vm).filters.tests).toBe('hide')
  })
})

describe('synthèse par gravité : attente et échec', () => {
  it('tirets et message quand la synthèse échoue ; un outil invalide ne fait ni puce ni filtre', async () => {
    setUser('viewer')
    route('GET', '/api/findings', () => ({ items: [ROW], total: 1 }))
    route('GET', '/api/findings/summary', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(FindingsPage, { route: '/findings?tool=Trivy' })
    await settle()
    expect(q('[data-testid="summary-error"]')!.textContent).toBe('Synthèse indisponible')
    expect(q('[data-testid="summary-high"]')!.textContent).toContain('—')
    expect(q('[data-testid="chip-tool"]')).toBeNull()
    expect(callsTo('GET', '/api/findings')[0]!.query.tool).toBeUndefined()
  })
})
