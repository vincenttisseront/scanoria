// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.10 (Q3) : rappel des variantes sur la fiche d'un résultat confirmé.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import FindingsVariants from '~/components/findings/Variants.vue'
import { bodyText, clearBody, mountIn, resetApi, route, setLocale, settle } from './helpers'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(() => {
  resetApi()
  clearBody()
})

describe('variantes sur la fiche', () => {
  const mounted = async (n: number) => {
    clearBody()
    route('GET', '/api/variants/f1', () => ({ same_project: Array(n).fill({}), other_projects: [] }))
    await mountIn(FindingsVariants, { props: { findingId: 'f1' } })
    await settle()
    return bodyText()
  }
  it('dit combien, avec un lien vers la page', async () => {
    expect(await mounted(3)).toContain('3 autre(s) résultat(s)')
    expect(document.querySelector('[data-testid="finding-variants"] a')?.getAttribute('href')).toBe('/findings/variants?finding=f1')
    expect(await mounted(0)).toContain('Aucune variante')
  })
  it('rien si la lecture échoue', async () => {
    await mountIn(FindingsVariants, { props: { findingId: 'f2' } })
    await settle()
    expect(document.querySelector('[data-testid="finding-variants"]')).toBeNull()
  })
})
