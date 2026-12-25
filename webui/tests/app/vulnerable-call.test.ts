// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.8 (Q5) : fonction vulnérable dans la liste et dans la fiche.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, mountIn, setLocale, settle } from './helpers'
import VulnerableCallView from '~/components/findings/VulnerableCall.vue'
import en from '~~/i18n/locales/en'
import fr from '~~/i18n/locales/fr'
import { CALL_NOTES, CALL_SOURCES, CALL_STATES, type VulnerableCall } from '#shared/vulnerable-call'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(clearBody)

const call = (o: Partial<VulnerableCall>): VulnerableCall => ({ state: 'unknown', source: 'advisory', note: null, functions: ['x/lib.Parse'], locations: [], tests_only: false, ...o })
const show = async (c: VulnerableCall | null, compact = false) => {
  clearBody()
  await mountIn(VulnerableCallView, { props: { call: c, compact } })
  await settle()
  return bodyText().trim()
}

describe('fonction vulnérable d’une CVE', () => {
  it('fiche : emplacements bornés, origine des noms, jamais « sans risque »', async () => {
    const locations = Array.from({ length: 7 }, (_, i) => ({ path: 'cmd/main.go', line: i + 1, symbol: 'x/lib.Parse' }))
    const text = await show(call({ state: 'called', locations }))
    expect(text).toContain('Appelée par votre code')
    expect(text).toContain('cmd/main.go:5')
    expect(text).not.toContain('cmd/main.go:6')
    expect(text).toContain('Voir 2 autres emplacements')
    expect(await show(call({ state: 'called', source: 'text', locations: locations.slice(0, 1), tests_only: true }))).toContain('Seulement dans des fichiers de test')
    for (const state of CALL_STATES.filter(s => s !== 'called')) expect(await show(call({ state }))).toContain('Une autre dépendance peut appeler cette fonction')
    expect(await show(null)).toContain('prochaine analyse')
  })

  it('liste : une pastille pour un appel relevé seulement', async () => {
    expect(await show(call({ state: 'called' }), true)).toBe('fonction appelée')
    expect(await show(call({ state: 'called', tests_only: true }), true)).toBe('appelée dans les tests')
    for (const state of ['imported', 'not-imported', 'unknown'] as const) expect(await show(call({ state }), true)).toBe('')
    expect(await show(null, true)).toBe('')
  })

  it('chaque état, note et origine a son texte, en français et en anglais', () => {
    for (const l of [fr, en]) {
      const s = (l as unknown as { findings: { call: Record<'title' | 'filterName' | 'note' | 'source', Record<string, string>> } }).findings.call
      for (const k of CALL_STATES) expect(s.title[k] && s.filterName[k]).toBeTruthy()
      for (const k of [...CALL_NOTES, 'never', 'tests']) expect(s.note[k]).toBeTruthy()
      for (const k of CALL_SOURCES) expect(s.source[k]).toBeTruthy()
    }
  })
})
