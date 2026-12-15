// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page « Mon compte ». La connexion est servie par React : tests/ui/login.test.tsx.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, button, callsTo, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import AccountPage from '~/pages/account.vue'

const { navigateToMock, toastAdd } = vi.hoisted(() => ({ navigateToMock: vi.fn(), toastAdd: vi.fn() }))
mockNuxtImport('navigateTo', () => navigateToMock)
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  navigateToMock.mockReset()
  toastAdd.mockReset()
  setUser(null)
})
afterEach(() => {
  resetApi()
  clearBody()
})

async function fill(wrapper: Awaited<ReturnType<typeof mountIn>>, type: string, values: string[]) {
  const inputs = wrapper.findAll(`input[type="${type}"]`)
  for (const [i, v] of values.entries()) await inputs[i]!.setValue(v)
}

describe('mon compte', () => {
  it('changement imposé : alerte, bouton inactif tant que la saisie est invalide, puis retour à l’accueil', async () => {
    setUser('viewer', { must_change_password: true })
    route('POST', '/api/auth/password', () => ({ ok: true }))
    route('GET', '/api/auth/session', () => ({ authenticated: true, csrf: 'c2', address: null, user: { id: 1, username: 'alice', display_name: null, role: 'viewer', locale: 'fr', must_change_password: false } }))
    const w = await mountIn(AccountPage)
    expect(w.text()).toContain('Pour continuer, choisissez un nouveau mot de passe.')
    expect(w.text()).toContain('alice · Lecteur')
    const save = () => button('Enregistrer')
    expect(save().disabled).toBe(true)
    await fill(w, 'password', ['ancien-mot-de-passe', 'nouveau-mot-de-passe', 'autre-chose-encore'])
    expect(w.text()).toContain('Les deux mots de passe diffèrent.')
    expect(save().disabled).toBe(true)
    await fill(w, 'password', ['ancien-mot-de-passe', 'nouveau-mot-de-passe', 'nouveau-mot-de-passe'])
    expect(save().disabled).toBe(false)
    await w.find('form').trigger('submit')
    await settle()
    expect(callsTo('POST', '/api/auth/password')[0]!.body).toEqual({ current_password: 'ancien-mot-de-passe', new_password: 'nouveau-mot-de-passe' })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success' }))
    expect(navigateToMock).toHaveBeenCalledWith('/')
    expect((w.find('input[type="password"]').element as HTMLInputElement).value).toBe('')
  })

  it('mot de passe actuel incorrect : message traduit, pas de redirection', async () => {
    setUser('admin')
    route('POST', '/api/auth/password', () => apiFail(400, 'E_CURRENT_PASSWORD'))
    const w = await mountIn(AccountPage)
    expect(w.text()).not.toContain('Pour continuer')
    await fill(w, 'password', ['faux-mot-de-passe', 'nouveau-mot-de-passe', 'nouveau-mot-de-passe'])
    await w.find('form').trigger('submit')
    await settle()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Le mot de passe actuel est incorrect.', color: 'error' }))
    expect(navigateToMock).not.toHaveBeenCalled()
  })
})
