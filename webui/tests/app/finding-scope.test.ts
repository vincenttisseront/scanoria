// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.4 (Q4) : portée d'un résultat dans la liste et dans sa fiche.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, mountIn, setLocale, settle } from './helpers'
import Scope from '~/components/findings/Scope.vue'
import en from '~~/i18n/locales/en'
import fr from '~~/i18n/locales/fr'
import { FINDING_SCOPES, SCOPE_FILTERS, SCOPE_REASONS, type ScopeInfo } from '#shared/scope'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(clearBody)

const show = async (scope: ScopeInfo | null, compact = false) => {
  clearBody()
  await mountIn(Scope, { props: { scope, compact } })
  await settle()
  return bodyText().trim()
}

describe('portée d’un résultat', () => {
  it('fiche : conclusion, fichier qui la justifie et effet ; sans conclusion, traité comme livré', async () => {
    const dev = await show({ scope: 'development', reason: 'lock', file: 'webui/package-lock.json' })
    expect(dev).toContain('Développement seulement')
    expect(dev).toContain('webui/package-lock.json')
    expect(dev).toContain('le verdict ne changent pas')
    expect(await show({ scope: 'production', reason: 'image-dev', file: 'Dockerfile' })).not.toContain('verdict')
    expect(await show(null)).toContain('traité comme livré')
  })

  it('liste : une pastille seulement pour ce qui n’est pas livré', async () => {
    expect(await show({ scope: 'development', reason: 'lock', file: 'a' }, true)).toBe('développement')
    expect(await show({ scope: 'not-shipped', reason: 'image-none', file: 'a' }, true)).toBe('hors image')
    expect(await show({ scope: 'production', reason: 'lock', file: 'a' }, true)).toBe('')
    expect(await show(null, true)).toBe('')
  })

  it('chaque portée et chaque raison a son texte, en français et en anglais', () => {
    for (const l of [fr, en]) {
      const s = (l as unknown as { findings: { scope: Record<'name' | 'badge' | 'reason', Record<string, string>> } }).findings.scope
      for (const k of SCOPE_FILTERS) expect(s.name[k]).toBeTruthy()
      for (const k of SCOPE_REASONS) expect(s.reason[k]).toBeTruthy()
      for (const k of FINDING_SCOPES) expect(k === 'production' || s.badge[k]).toBeTruthy()
    }
  })
})
