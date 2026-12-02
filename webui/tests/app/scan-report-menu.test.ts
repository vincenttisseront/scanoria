// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Rapport d'une analyse (§ 6.3) : page imprimable ouverte dans un nouvel
// onglet (blocage signalé), PDF téléchargé dans la langue de l'utilisateur,
// erreur affichée.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, clearBody, mountIn, resetApi, setLocale, settle } from './helpers'
import ReportMenu from '~/components/scans/ReportMenu.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)
const realFetch = globalThis.fetch
const realOpen = window.open
const realClick = HTMLAnchorElement.prototype.click
const anchorClicks: string[] = []
beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
  anchorClicks.length = 0
  HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) {
    anchorClicks.push(this.download)
  }
})
afterEach(() => {
  globalThis.fetch = realFetch
  window.open = realOpen
  HTMLAnchorElement.prototype.click = realClick
  resetApi()
  clearBody()
})

const SCAN = '22222222-2222-4222-8222-222222222222'

async function choose(label: string) {
  const trigger = document.body.querySelector<HTMLButtonElement>('[data-testid="scan-report"]')!
  trigger.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerType: 'mouse' }))
  trigger.dispatchEvent(new MouseEvent('click', { bubbles: true }))
  await settle()
  const el = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).find(e => e.textContent?.includes(label))
  if (!el) throw new Error(`entrée introuvable : ${label}`)
  el.click()
  await settle()
}

describe('rapport d’une analyse', () => {
  it('page imprimable dans un nouvel onglet, sans accès à la console', async () => {
    const win = { opener: {} as unknown }
    window.open = vi.fn(() => win as unknown as Window)
    await mountIn(ReportMenu, { props: { scanId: SCAN } })
    expect(bodyText()).toContain('Rapport')
    await choose('Ouvrir le rapport imprimable')
    expect(window.open).toHaveBeenCalledWith(`/api/scans/${SCAN}/report?format=html&locale=fr`, '_blank')
    expect(win.opener).toBeNull()
    expect(toastAdd).not.toHaveBeenCalled()
  })

  it('fenêtre bloquée : message', async () => {
    window.open = vi.fn(() => null)
    await mountIn(ReportMenu, { props: { scanId: SCAN } })
    await choose('Ouvrir le rapport imprimable')
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'warning' }))
  })

  it('PDF téléchargé ; refus du serveur affiché', async () => {
    const calls: string[] = []
    globalThis.fetch = vi.fn(async (url: RequestInfo | URL) => {
      calls.push(String(url))
      return new Response('%PDF-', { status: 200, headers: { 'content-disposition': 'attachment; filename="demo-7-rapport.pdf"' } })
    }) as typeof fetch
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    await mountIn(ReportMenu, { props: { scanId: SCAN } })
    await choose('Télécharger le PDF')
    expect(calls).toEqual([`/api/scans/${SCAN}/report?format=pdf&locale=fr`])
    expect(anchorClicks).toEqual(['demo-7-rapport.pdf'])

    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ statusCode: 404, data: { code: 'E_SCAN_NOT_FOUND' } }), { status: 404 })) as typeof fetch
    await choose('Télécharger le PDF')
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
  })
})
