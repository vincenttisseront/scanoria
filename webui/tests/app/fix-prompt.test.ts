// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Prompt de correction (1.4.14) : texte montré avant la copie, attente, copie
// dans le presse-papiers et son échec, refus du serveur, rien à corriger.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle } from './helpers'
import FixPrompt from '~/components/findings/FixPrompt.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)
const writeText = vi.fn()
beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
  writeText.mockReset()
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } })
})
afterEach(() => {
  resetApi()
  clearBody()
})

const URL = '/api/scans/22222222-2222-4222-8222-222222222222/fix-prompt'
const q = <T extends HTMLElement>(id: string) => document.body.querySelector<T>(`[data-testid="${id}"]`)
async function openModal() {
  await mountIn(FixPrompt, { props: { url: URL } })
  await click(q('fix-prompt')!)
  await settle()
}

describe('prompt de correction', () => {
  it('texte affiché en entier, reste annoncé, puis copié', async () => {
    route('GET', URL, () => ({ text: 'Corrige <b>ceci</b>', included: 40, total: 52 }))
    await openModal()
    expect(callsTo('GET', URL)[0]!.query).toEqual({ locale: 'fr' })
    expect(q<HTMLTextAreaElement>('fix-prompt-text')!.value).toBe('Corrige <b>ceci</b>')
    expect(bodyText()).toContain('40 problèmes repris sur 52')
    expect(bodyText()).toContain('Rien n’est envoyé par l’appliance')
    await click(q('fix-prompt-copy')!)
    await settle()
    expect(writeText).toHaveBeenCalledWith('Corrige <b>ceci</b>')
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success' }))
  })

  it('presse-papiers refusé : le texte reste affiché', async () => {
    route('GET', URL, () => ({ text: 'x', included: 1, total: 1 }))
    writeText.mockRejectedValue(new Error('refus'))
    await openModal()
    await click(q('fix-prompt-copy')!)
    await settle()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
    expect(q('fix-prompt-text')).not.toBeNull()
  })

  it('projet « aucun envoi à l’IA » : raison affichée, rien à copier', async () => {
    route('GET', URL, () => {
      throw Object.assign(new Error('E_AI_OPT_OUT'), { statusCode: 403, data: { code: 'E_AI_OPT_OUT' } })
    })
    await openModal()
    expect(bodyText()).toContain('aucun prompt de correction n’est préparé')
    expect(q<HTMLButtonElement>('fix-prompt-copy')!.disabled).toBe(true)
  })

  it('rien à corriger ; en anglais', async () => {
    await setLocale('en')
    route('GET', URL, () => ({ text: '', included: 0, total: 0 }))
    await openModal()
    expect(callsTo('GET', URL)[0]!.query).toEqual({ locale: 'en' })
    expect(q('fix-prompt-empty')!.textContent).toContain('Nothing to fix')
    expect(q<HTMLButtonElement>('fix-prompt-copy')!.disabled).toBe(true)
  })
})
