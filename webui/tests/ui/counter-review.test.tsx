// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Contre-expertises (1.6.12, Q8).

import { act, fireEvent } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import type { CounterReviewList, CounterReviewRow } from '#shared/counter-review'
import { apiFail, callsTo, renderApp, resetApi, route, screen, settle } from './helpers'

const row = (id: string, over: Partial<CounterReviewRow> = {}): CounterReviewRow => ({
  id, project_name: 'Portail', title: 'Requête SQL', tool: 'opengrep', rule_id: 'sql', severity: 'high', path: 'src/a.ts', start_line: 4,
  conclusion: 'check', disagreement: 'both', refuted: true, proven: true, refute: 'Valeur filtrée.', prove: 'Entrée non filtrée.', model: 'qwen', ...over,
})
const list = (over: Partial<CounterReviewList> = {}): CounterReviewList => ({ enabled: true, counts: { 'check': 1, 'likely-real': 1, 'likely-false-positive': 0 }, total: 2, items: [row('a'), row('b', { conclusion: 'likely-real', disagreement: null, refuted: false, path: null })], ...over })
const click = async (el: HTMLElement) => {
  await act(async () => {
    fireEvent.click(el)
  })
  await settle()
}

beforeEach(() => {
  resetApi()
  route('GET', '/api/findings/summary', () => ({ projects: [{ project_id: 'p', project_name: 'Portail' }] }))
})

describe('contre-expertises', () => {
  it('montre les deux avis, la conclusion, et filtre', async () => {
    route('GET', '/api/ai/counter-reviews', () => list())
    await renderApp('/findings/counter-review')
    const a = screen.getByTestId('counter-a').textContent
    for (const x of ['à vérifier par une personne', 'elles se contredisent', 'Valeur filtrée.', 'Entrée non filtrée.', 'src/a.ts:4', 'qwen']) expect(a).toContain(x)
    expect(screen.getByTestId('counter-b').textContent).toMatch(/s’accordent.*aucune raison trouvée/)
    await click(screen.getByRole('combobox', { name: 'Conclusion' }))
    await click(screen.getByRole('option', { name: 'probablement réel (1)' }))
    expect(callsTo('GET', '/api/ai/counter-reviews').at(-1)!.url).toContain('conclusion=likely-real')
    await click(screen.getByRole('combobox', { name: 'Projet' }))
    await click(screen.getByRole('option', { name: 'Portail' }))
    expect(callsTo('GET', '/api/ai/counter-reviews').at(-1)!.url).toContain('project_id=p')
  })

  it('sans connecteur, vide, erreur, plusieurs pages', async () => {
    route('GET', '/api/ai/counter-reviews', () => list({ enabled: false, items: [], total: 0 }))
    const r = await renderApp('/findings/counter-review')
    expect(screen.getByTestId('counter-off').textContent).toContain('Connecteur IA absent')
    expect(screen.queryByRole('combobox', { name: 'Conclusion' })).toBeNull()
    r.unmount()
    route('GET', '/api/ai/counter-reviews', () => list({ items: [], total: 0 }))
    const e = await renderApp('/findings/counter-review')
    expect(screen.getByTestId('counter-empty')).toBeTruthy()
    e.unmount()
    route('GET', '/api/ai/counter-reviews', () => apiFail(500, 'E_INTERNAL'))
    const f = await renderApp('/findings/counter-review')
    expect(screen.queryByTestId('counter-empty')).toBeNull()
    f.unmount()
    route('GET', '/api/ai/counter-reviews', () => list({ total: 45 }))
    await renderApp('/findings/counter-review')
    await click(screen.getByRole('button', { name: /2/ }))
    expect(callsTo('GET', '/api/ai/counter-reviews').at(-1)!.url).toContain('offset=20')
  })
})
