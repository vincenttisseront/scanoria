// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Fiabilité des règles (1.5.0, Q9).

import { act, fireEvent, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { isoDay, triageRuleHref, visibleRules, type Reliability, type RuleRow } from '#ui/pages/Reliability'
import { apiFail, callsTo, renderApp, resetApi, route, screen, settle, user } from './helpers'

const rule = (over: Partial<RuleRow> = {}): RuleRow => ({
  tool: 'opengrep', rule_id: 'eval', title: 'Appel à eval', category: 'sast', real: 1, false_positive: 9, bulk_false_positive: 2, open: 3,
  projects: 1, state: 'noisy', last_judged_at: '2026-12-20T08:00:00Z', demotion_id: null, ...over,
})
const PROJECT = '0f8fad5b-d9cb-469f-a165-70867728950e'
const DATA: Reliability = {
  min_judged: 5, truncated: false,
  tools: [{ tool: 'opengrep', real: 6, false_positive: 9, open: 4, state: 'mixed' }],
  rules: [rule({ rule_id: 'sql', title: 'Requête SQL', real: 5, false_positive: 0, state: 'reliable' }), rule()],
  demotions: [{ id: 'd1', project_id: PROJECT, project_name: 'Portail', tool: 'bandit', rule_id: 'B101', reason: 'assert', expires_on: '2027-01-10', created_by: 'alice', created_at: '2026-12-20T08:00:00Z' }],
}
const btn = (name: string, root: HTMLElement = document.body) => within(root).getByRole('button', { name })
const click = async (el: HTMLElement) => {
  await act(async () => {
    fireEvent.click(el)
  })
  await settle()
}
async function chooseProject() {
  await click(screen.getByRole('combobox', { name: 'Projet' }))
  await click(screen.getByRole('option', { name: 'Portail' }))
}

beforeEach(() => {
  resetApi()
  route('GET', '/api/findings/summary', () => ({ projects: [{ project_id: PROJECT, project_name: 'Portail' }] }))
  route('GET', '/api/rule-reliability', () => DATA)
  route('GET', '/api/rule-reliability/rule', () => ({ items: [{ id: 'f1', project_name: 'Portail', title: 'Appel à eval', path: 'tests/a.py', start_line: 3, label: 'false-positive', reason: 'code de test', by: 'alice', at: '2026-12-20T08:00:00Z' }], false_positive_dir: 'tests/**' }))
  route('POST', '/api/rule-reliability/demotions/simulate', () => ({ hidden: 2, kept: 1, projects: 1 }))
})

afterEach(() => vi.unstubAllGlobals())

describe('fiabilité des règles', () => {
  it('fonctions : tri, filtre, lien pré-rempli', () => {
    const rules = [rule({ rule_id: 'a', real: 5, false_positive: 5, state: 'mixed' }), rule({ rule_id: 'b' }), rule({ rule_id: 'c', real: 0, false_positive: 2, state: 'learning' })]
    expect(visibleRules(rules, 'all', '').map(r => r.rule_id)).toEqual(['b', 'a', 'c'])
    expect(visibleRules(rules, 'learning', '').map(r => r.rule_id)).toEqual(['c'])
    expect(visibleRules(rules, 'all', ' EVAL ')).toHaveLength(3)
    expect(visibleRules(rules, 'all', 'absent')).toEqual([])
    expect(isoDay(30, Date.parse('2026-12-25T10:00:00Z'))).toBe('2027-01-24')
    const q = new URL(triageRuleHref(rule(), 'tests/**', PROJECT, 'motif'), 'http://x').searchParams
    expect(Object.fromEntries(q)).toEqual({ tool: 'opengrep', rule: 'eval', path: 'tests/**', action: 'false-positive', reason: 'motif', project_id: PROJECT })
    expect(triageRuleHref(rule(), 'tests/**', 'all', 'motif')).not.toContain('project_id')
  })

  it('liste, bandeau, filtre par état ; un lecteur ne voit aucun remède', async () => {
    const { container } = await renderApp('/findings/reliability', { user: user('viewer') })
    expect(container.textContent).toContain('1 règle se trompe presque toujours')
    expect(container.textContent).toContain('1 vrai, 9 faux positifs')
    expect(screen.getByTestId('reliability-demotions').textContent).toContain('Portail, jusqu’au 2027-01-10, par alice')
    expect(within(screen.getByTestId('reliability-demotions')).queryByRole('button')).toBeNull()
    await click(screen.getByRole('radio', { name: 'Fiable' }))
    expect(screen.queryByTestId('review-eval')).toBeNull()
    expect(screen.getByTestId('review-sql')).toBeTruthy()
    await click(screen.getByRole('radio', { name: 'Toutes' }))
    await click(screen.getByTestId('review-eval'))
    const detail = screen.getByTestId('reliability-detail')
    expect(detail.textContent).toContain('9 faux positifs sur 10 résultats jugés')
    expect(detail.textContent).toContain('2 faux positifs posés par des règles de tri')
    expect(detail.textContent).toContain('tests/a.py:3')
    expect(within(detail).queryByTestId('remedy-demote')).toBeNull()
  })

  it('mise de côté : projet choisi, effet affiché avant de valider, puis relecture', async () => {
    route('POST', '/api/rule-reliability/demotions', () => ({ id: 'd2' }))
    await renderApp('/findings/reliability', { user: user('operator') })
    await click(screen.getByTestId('review-eval'))
    // Toute l'appliance : administrateur seulement.
    expect(screen.queryByTestId('remedy-demote')).toBeNull()
    expect(screen.getByTestId('remedy-path').getAttribute('href')).toContain('/findings/rules?tool=opengrep&rule=eval')
    await click(btn('Fermer', screen.getByTestId('reliability-detail')))
    await chooseProject()
    expect(callsTo('GET', '/api/rule-reliability').at(-1)!.url).toContain(PROJECT)
    await click(screen.getByTestId('review-eval'))
    await click(screen.getByTestId('remedy-demote'))
    const dialog = screen.getByTestId('demote-dialog')
    expect(dialog.textContent).toContain('2 résultats quitteront « À corriger »')
    expect(dialog.textContent).toContain('1 résultat y restera')
    const before = callsTo('GET', '/api/rule-reliability').length
    await click(btn('Mettre de côté', dialog))
    expect(callsTo('POST', '/api/rule-reliability/demotions')[0]!.body).toEqual({
      project_id: PROJECT, tool: 'opengrep', rule_id: 'eval', reason: 'Règle peu fiable ici : 9 faux positifs sur 10 résultats jugés.', expires_on: isoDay(90),
    })
    expect(callsTo('GET', '/api/rule-reliability').length).toBe(before + 1)
    expect(screen.queryByTestId('demote-dialog')).toBeNull()
  })

  it('refus du serveur affiché, la modale reste ouverte ; rétablissement confirmé', async () => {
    route('POST', '/api/rule-reliability/demotions', () => apiFail(409, 'E_EXISTS'))
    route('DELETE', '/api/rule-reliability/demotions/d1', () => ({ ok: true }))
    await renderApp('/findings/reliability', { user: user('admin') })
    await click(screen.getByTestId('review-eval'))
    await click(screen.getByTestId('remedy-demote'))
    await click(btn('Mettre de côté', screen.getByTestId('demote-dialog')))
    expect(document.body.textContent).toContain('Cet élément existe déjà.')
    await click(btn('Annuler', screen.getByTestId('demote-dialog')))
    await click(btn('Rétablir', screen.getByTestId('reliability-demotions')))
    const confirm = screen.getAllByTestId('confirm-dialog').find(d => d.closest('dialog')?.open)!
    await click(btn('Rétablir', confirm))
    expect(callsTo('DELETE', '/api/rule-reliability/demotions/d1')).toHaveLength(1)
  })

  it('téléphone : listes au lieu des tableaux, mêmes actions', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({ matches: false, media: query, addEventListener: () => {}, removeEventListener: () => {} }))
    const { container } = await renderApp('/findings/reliability')
    expect(container.querySelector('table')).toBeNull()
    expect(container.textContent).toContain('3 ouverts')
    await click(screen.getByRole('combobox', { name: 'Fiabilité' }))
    await click(screen.getByRole('option', { name: 'Fiable' }))
    expect(screen.queryByTestId('review-eval')).toBeNull()
    await click(screen.getByTestId('review-sql'))
    expect(screen.getByTestId('reliability-detail').textContent).toContain('Requête SQL')
  })

  it('aucun jugement, puis erreur de lecture', async () => {
    route('GET', '/api/rule-reliability', () => ({ min_judged: 5, tools: [], rules: [], demotions: [], truncated: false }))
    const { unmount } = await renderApp('/findings/reliability')
    expect(screen.getByTestId('reliability-empty').textContent).toContain('Aucun jugement pour l’instant')
    unmount()
    route('GET', '/api/rule-reliability', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/findings/reliability')
    expect(screen.queryByTestId('reliability-empty')).toBeNull()
  })
})
