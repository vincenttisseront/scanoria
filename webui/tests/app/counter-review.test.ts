// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.12 (Q8) : contre-expertise sur la fiche d'un résultat.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import AiCounterReview from '~/components/ai/CounterReview.vue'
import { conclude, type CounterSide } from '#shared/counter-review'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle } from './helpers'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(() => {
  resetApi()
  clearBody()
})
const side = (over: Partial<CounterSide>): CounterSide => ({ task_id: 't', holds: false, summary: 'S', evidence: [], missing: '', downgraded: false, feedback: null, ...over })
const task = (output: unknown) => ({ enabled: true, opt_out: false, task: { id: 't1', status: 'done', locale: 'fr', error: null, output, model: 'qwen', model_digest: null, generated_at: null } })

describe('contre-expertise', () => {
  it('conclusion : accord, contradiction, aucune preuve', () => {
    expect(conclude(true, false)).toEqual({ conclusion: 'likely-false-positive', disagreement: null })
    expect(conclude(false, true)).toEqual({ conclusion: 'likely-real', disagreement: null })
    expect(conclude(true, true)).toEqual({ conclusion: 'check', disagreement: 'both' })
    expect(conclude(false, false)).toEqual({ conclusion: 'check', disagreement: 'neither' })
  })

  it('montre les deux lectures, leurs citations et un retour pour chacune', async () => {
    route('GET', '/api/ai/counter-review', () => task({
      ...conclude(false, true), refute: side({ task_id: 'r', downgraded: true, missing: 'le routeur' }),
      prove: side({ task_id: 'p', holds: true, summary: 'Entrée directe.', evidence: [{ quote: 'db.query(a + b)', explanation: 'Concaténation.' }] }),
    }))
    route('POST', '/api/ai/feedback', () => ({}))
    await mountIn(AiCounterReview, { props: { findingId: 'f1' } })
    await settle()
    const text = bodyText()
    for (const x of ['probablement réel', 'Contre : aucune raison trouvée', 'Pour : une attaque paraît possible', 'db.query(a + b)', 'le routeur', 'elle n’a pas été retenue']) expect(text).toContain(x)
    const up = document.querySelectorAll('[data-testid="ai-vote-up"]')
    expect(up).toHaveLength(2)
    await click(up[1]!)
    expect(callsTo('POST', '/api/ai/feedback')[0]!.body).toEqual({ task_id: 'p', vote: 1 })
  })

  it('à la demande ; rien sans connecteur', async () => {
    route('GET', '/api/ai/counter-review', () => ({ enabled: true, opt_out: false, task: null }))
    route('POST', '/api/ai/counter-review', () => ({ task_ids: [] }))
    await mountIn(AiCounterReview, { props: { findingId: 'f1' } })
    await settle()
    await click(button('Demander une contre-expertise'))
    expect(callsTo('POST', '/api/ai/counter-review')[0]!.body).toMatchObject({ subject_id: 'f1' })
    clearBody()
    route('GET', '/api/ai/counter-review', () => ({ enabled: false, opt_out: false, task: null }))
    await mountIn(AiCounterReview, { props: { findingId: 'f2' } })
    await settle()
    expect(bodyText()).not.toContain('contre-expertise')
  })
})
