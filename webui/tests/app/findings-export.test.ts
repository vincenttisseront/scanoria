// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0.11 : export de la vue des résultats (vue consolidée d'une analyse) :
// bouton présent sur la page Résultats, filtres transmis à
// /api/findings/export, CSV en point-virgule en français, erreur affichée.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ExportMenu from '~/components/findings/ExportMenu.vue'
import FindingsPage from '~/pages/findings/index.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)
const realFetch = globalThis.fetch
const realClick = HTMLAnchorElement.prototype.click
const anchorClicks: string[] = []
beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
  anchorClicks.length = 0
  // Le téléchargement passe par un lien éphémère : aucune navigation en test.
  HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) {
    anchorClicks.push(this.download)
  }
})
afterEach(() => {
  globalThis.fetch = realFetch
  HTMLAnchorElement.prototype.click = realClick
  resetApi()
  clearBody()
})

const SCAN = '22222222-2222-4222-8222-222222222222'

async function openMenu() {
  const trigger = document.body.querySelector<HTMLButtonElement>('[data-testid="findings-export"]')!
  trigger.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerType: 'mouse' }))
  trigger.dispatchEvent(new MouseEvent('click', { bubbles: true }))
  await settle()
}
function item(label: string): HTMLElement {
  const el = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).find(e => e.textContent?.includes(label))
  if (!el) throw new Error(`entrée introuvable : ${label}`)
  return el
}

describe('export de la vue des résultats', () => {
  it('trois formats ; filtres de la vue transmis, pagination ignorée, CSV en point-virgule', async () => {
    const calls: string[] = []
    globalThis.fetch = vi.fn(async (url: RequestInfo | URL) => {
      calls.push(String(url))
      return new Response('"project"', { status: 200, headers: { 'content-disposition': 'attachment; filename="demo-7-consolide.csv"' } })
    }) as typeof fetch
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    await mountIn(ExportMenu, { props: { query: { scan_id: SCAN, grouped: 'true', limit: 50, offset: 0, q: '' } } })
    await openMenu()
    expect(bodyText()).toContain('CSV (tableur)')
    expect(bodyText()).toContain('JSON')
    expect(bodyText()).toContain('SARIF 2.1.0 fusionné')
    item('CSV (tableur)').click()
    await settle()
    expect(calls).toHaveLength(1)
    const u = new URL(calls[0]!, 'http://x')
    expect(u.pathname).toBe('/api/findings/export')
    expect(Object.fromEntries(u.searchParams)).toEqual({ scan_id: SCAN, grouped: 'true', format: 'csv', delimiter: 'semicolon' })
    expect(anchorClicks).toEqual(['demo-7-consolide.csv'])
    expect(toastAdd).not.toHaveBeenCalled()
  })

  it('refus du serveur affiché', async () => {
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ statusCode: 403, data: { code: 'E_FORBIDDEN' } }), { status: 403 })) as typeof fetch
    await mountIn(ExportMenu, { props: { query: { scan_id: SCAN } } })
    await openMenu()
    item('JSON').click()
    await settle()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Votre rôle ne permet pas cette action.', color: 'error' }))
  })

  it('page Résultats : bouton d’export seulement s’il y a des résultats', async () => {
    setUser('viewer')
    route('GET', '/api/findings', () => ({ items: [], total: 0 }))
    route('GET', '/api/findings/summary', () => ({ projects: [] }))
    await mountIn(FindingsPage, { route: `/findings?scan_id=${SCAN}&status=all` })
    await settle()
    expect(document.body.querySelector('[data-testid="findings-export"]')).toBeNull()
  })
})
