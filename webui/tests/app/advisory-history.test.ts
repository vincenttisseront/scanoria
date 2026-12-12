// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.0 (W15) : historique de l'avis dans la fiche d'un résultat de dépendance.
// Avis retiré signalé (avec ou sans date), changements du plus récent au plus
// ancien, liste tronquée signalée, rien sans historique, échec signalé.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import AdvisoryHistory from '~/components/findings/AdvisoryHistory.vue'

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
const ev = (change: string, p: Record<string, unknown> = {}) => ({
  advisory_id: 'GHSA-aaaa-bbbb-cccc', ecosystem: 'npm', change, modified_at: null, withdrawn_at: null, seen_at: '2026-12-10T08:00:00Z', ...p,
})

describe('historique de l’avis (W15)', () => {
  it('avis retiré : signalé avec sa date ; changements listés', async () => {
    route('GET', `/api/findings/${ID}/advisories`, () => ({
      ids: ['GHSA-aaaa-bbbb-cccc'],
      withdrawn: { advisory_id: 'GHSA-aaaa-bbbb-cccc', ecosystem: 'npm', withdrawn_at: '2026-12-11T10:00:00Z' },
      events: [ev('withdrawn', { withdrawn_at: '2026-12-11T10:00:00Z' }), ev('modified', { modified_at: '2026-12-05T10:00:00Z' }), ev('new')],
      truncated: true,
    }))
    await mountIn(AdvisoryHistory, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="advisory-withdrawn"]')!.textContent).toContain('Avis GHSA-aaaa-bbbb-cccc retiré par sa source')
    expect(bodyText()).toContain('ce résultat ne compte plus dans le quality gate')
    expect(qa('[data-slot="advisory-event"]').map(e => e.dataset.change)).toEqual(['withdrawn', 'modified', 'new'])
    expect(bodyText()).toContain('Publié GHSA-aaaa-bbbb-cccc · npm')
    expect(bodyText()).toContain('Seuls les 50 changements les plus récents sont montrés.')
  })

  it('retrait sans date, anglais', async () => {
    await setLocale('en')
    route('GET', `/api/findings/${ID}/advisories`, () => ({
      ids: ['OSV-2026-1'], withdrawn: { advisory_id: 'OSV-2026-1', ecosystem: 'PyPI', withdrawn_at: null }, events: [], truncated: false,
    }))
    await mountIn(AdvisoryHistory, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="advisory-withdrawn"]')).not.toBeNull()
    expect(qa('[data-slot="advisory-event"]')).toHaveLength(0)
  })

  it('aucun historique : rien d’affiché ; échec : signalé', async () => {
    route('GET', `/api/findings/${ID}/advisories`, () => ({ ids: [], withdrawn: null, events: [], truncated: false }))
    await mountIn(AdvisoryHistory, { props: { findingId: ID } })
    await settle()
    expect(q('[data-slot="advisory-history"]')).toBeNull()
    resetApi()
    clearBody()
    route('GET', `/api/findings/${ID}/advisories`, () => apiFail(500, 'E_INTERNAL'))
    await mountIn(AdvisoryHistory, { props: { findingId: ID } })
    await settle()
    expect(bodyText()).toContain('L’historique de l’avis n’a pas pu être chargé.')
  })
})
