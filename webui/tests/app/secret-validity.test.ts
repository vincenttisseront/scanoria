// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.3 (Q6) : validité d'un secret dans sa fiche et dans la liste.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, mountIn, setLocale, settle } from './helpers'
import SecretValidity from '~/components/findings/SecretValidity.vue'
import en from '~~/i18n/locales/en'
import fr from '~~/i18n/locales/fr'
import { VALIDITY_GROUPS, VALIDITY_KINDS } from '#shared/secret-validity'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(clearBody)

describe('validité d’un secret', () => {
  it('expiré : date et conseil ; sans conclusion : à traiter comme valide', async () => {
    await mountIn(SecretValidity, { props: { validity: { state: 'expires', expires_at: '2020-01-01T12:00:00Z' } } })
    await settle()
    expect(bodyText()).toMatch(/Expiré le .*2020/)
    expect(bodyText()).toContain('marquez-le révoqué')
    clearBody()
    await mountIn(SecretValidity, { props: { validity: null } })
    await settle()
    expect(bodyText()).toContain('Validité inconnue')
    expect(bodyText()).toContain('considérez-le comme valide')
  })

  it('pastille de la liste : rien quand la validité est inconnue', async () => {
    await mountIn(SecretValidity, { props: { validity: { state: 'checksum-ok', expires_at: null }, compact: true } })
    await settle()
    expect(bodyText()).toContain('jeton bien formé')
    clearBody()
    await mountIn(SecretValidity, { props: { validity: null, compact: true } })
    await settle()
    expect(bodyText().trim()).toBe('')
  })

  it('chaque état a son titre et son conseil, en français et en anglais', () => {
    for (const l of [fr, en]) {
      const v = (l as unknown as { findings: { validity: Record<'title' | 'advice' | 'badge' | 'group', Record<string, string>> } }).findings.validity
      for (const k of VALIDITY_KINDS) expect([v.title[k], v.advice[k], k === 'unknown' || v.badge[k]].every(Boolean)).toBe(true)
      for (const g of VALIDITY_GROUPS) expect(v.group[g]).toBeTruthy()
    }
  })
})
