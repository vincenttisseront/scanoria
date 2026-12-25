// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Variantes (1.6.10, Q3).

import { act, fireEvent, within } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import type { Variant, VariantDetail, VariantSummary } from '#shared/variants'
import { apiFail, callsTo, renderApp, resetApi, route, screen, settle, user } from './helpers'

const P = '0f8fad5b-d9cb-469f-a165-70867728950e'
const variant = (id: string, over: Partial<Variant> = {}): Variant => ({ id, project_id: P, project_name: 'Portail', kind: 'pattern', tool: 'opengrep', rule_id: 'sql', title: 'Requête SQL', severity: 'high', path: `src/${id}.ts`, start_line: 4, ...over })
const ORIGIN: VariantSummary = { ...variant('o1'), cwe: ['CWE-89'], confirmed_at: '2026-12-20T08:00:00Z', confirmed_by: 'alice', same_project: 2, other_projects: 1, rules: 0 }
const DETAIL: VariantDetail = {
  origin: ORIGIN, same_project: [variant('v1'), variant('v2', { kind: 'rule' })], other_projects: [variant('v3', { project_id: 'x', project_name: 'Boutique' })],
  judged: { confirmed: 0, false_positive: 2 }, rules: [{ ruleset_id: 'r', name: 'Maison', rule_id: 'sql-maison', version: 2, active: false, open: 1 }], truncated: false,
}
const click = async (el: HTMLElement) => {
  await act(async () => {
    fireEvent.click(el)
  })
  await settle()
}
const box = (id: string) => screen.getByRole('checkbox', { name: `Choisir src/${id}.ts:4` })

beforeEach(() => {
  resetApi()
  route('GET', '/api/findings/summary', () => ({ projects: [{ project_id: P, project_name: 'Portail' }] }))
  route('GET', '/api/variants', () => ({ items: [ORIGIN], truncated: false }))
  route('GET', '/api/variants/o1', () => DETAIL)
  route('GET', '/api/ai/rules', () => ({ enabled: true }))
})

describe('variantes', () => {
  it('liste les confirmés, ouvre le détail, confirme la sélection avec un motif', async () => {
    route('POST', '/api/findings/v1/status', () => ({}))
    route('POST', '/api/findings/v3/status', () => ({}))
    await renderApp('/findings/variants', { user: user('admin') })
    expect(screen.getByTestId('variants-list').textContent).toContain('3 variantes')
    await click(screen.getByTestId('variants-o1'))
    const detail = screen.getByTestId('variants-detail')
    expect(detail.textContent).toContain('2 résultats semblables ont déjà été jugés faux positifs')
    expect(within(screen.getByTestId('variants-others')).getByText(/Boutique/)).toBeTruthy()
    expect(screen.getByTestId('variants-rule').textContent).toMatch(/version 2.*inactive/)
    expect(within(detail).getByText('Proposer une règle')).toBeTruthy()
    expect(screen.queryByTestId('variants-confirm')).toBeNull()
    await click(box('v1'))
    await click(box('v2'))
    await click(box('v3'))
    await click(box('v2'))
    await click(screen.getByTestId('variants-confirm'))
    await click(within(screen.getByTestId('variants-dialog')).getByRole('button', { name: 'Confirmer' }))
    expect(callsTo('POST', '/api/findings/v1/status')[0]!.body).toEqual({ status: 'confirmed', reason: 'Variante de src/o1.ts:4, déjà confirmé' })
    expect(callsTo('POST', '/api/findings/v3/status')).toHaveLength(1)
    expect(screen.queryByTestId('variants-dialog')).toBeNull()
  })

  it('un échec garde la sélection restante', async () => {
    route('POST', '/api/findings/v1/status', () => ({}))
    route('POST', '/api/findings/v2/status', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/findings/variants?finding=o1', { user: user('admin') })
    await click(box('v1'))
    await click(box('v2'))
    await click(screen.getByTestId('variants-confirm'))
    await click(within(screen.getByTestId('variants-dialog')).getByRole('button', { name: 'Confirmer' }))
    expect(screen.getByTestId('variants-confirm').textContent).toContain('Confirmer 1 variante')
  })

  it('lecteur : ni choix ni règle à proposer ; sans IA, l’administrateur est renvoyé aux jeux de règles', async () => {
    route('GET', '/api/variants/o1', () => ({ ...DETAIL, rules: [], same_project: [], judged: { confirmed: 0, false_positive: 0 } }))
    await renderApp('/findings/variants?finding=o1', { user: user('viewer') })
    expect(screen.queryByRole('checkbox')).toBeNull()
    expect(screen.queryByTestId('variants-rule')).toBeNull()
    expect(screen.getByTestId('variants-same').textContent).toContain('Aucune variante')
  })

  it('sans connecteur IA', async () => {
    route('GET', '/api/ai/rules', () => ({ enabled: false }))
    await renderApp('/findings/variants?finding=o1', { user: user('admin') })
    expect(screen.getByTestId('variants-rule').textContent).toContain('connecteur IA')
    expect(screen.queryByText('Proposer une règle')).toBeNull()
  })

  it('aucun résultat confirmé', async () => {
    route('GET', '/api/variants', () => ({ items: [], truncated: false }))
    await renderApp('/findings/variants', { user: user('admin') })
    expect(screen.getByTestId('variants-empty').textContent).toContain('Aucun résultat confirmé')
  })
})
