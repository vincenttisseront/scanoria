// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Table commune (DataTable) : colonnes masquables et redimensionnables,
// choix mémorisés par navigateur ; et la page Analyses qui l'utilise.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { h } from 'vue'
import type { TableColumn } from '@nuxt/ui'
import { clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import DataTable from '~/components/DataTable.vue'
import ScansPage from '~/pages/scans/index.vue'
import { readTablePrefs, writeTablePrefs } from '~/composables/useTablePrefs'

enableAutoUnmount(afterEach)

interface Row { name: string, kind: string, size: number }
const rows: Row[] = [{ name: 'alpha', kind: 'scanner', size: 3 }, { name: 'beta', kind: 'service', size: 5 }]
const columns = [
  { id: 'name', header: 'Nom', enableHiding: false, cell: ({ row }) => h('b', row.original.name) },
  { id: 'kind', header: 'Type', cell: ({ row }) => row.original.kind },
  { id: 'size', header: 'Taille', cell: ({ row }) => String(row.original.size) },
] as TableColumn<Row>[] as unknown as TableColumn<unknown>[]
const KEY = 'scanoria.table.essai'

beforeEach(async () => {
  await setLocale('fr')
  localStorage.clear()
})
afterEach(() => {
  resetApi()
  clearBody()
  localStorage.clear()
})

function headers(w: { findAll: (s: string) => { text: () => string }[] }): string[] {
  return w.findAll('th').map(th => th.text())
}

async function openMenu(w: Awaited<ReturnType<typeof mountIn>>) {
  await w.get('[data-testid="table-columns"]').trigger('click')
  await settle()
}

function menuItem(label: string): HTMLElement {
  const el = [...document.body.querySelectorAll<HTMLElement>('[role="menuitemcheckbox"]')].find(e => e.textContent?.includes(label))
  if (!el) throw new Error(`entrée de menu absente : ${label}`)
  return el
}

describe('DataTable', () => {
  it('affiche toutes les colonnes par défaut, avec une poignée de redimensionnement chacune', async () => {
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    expect(headers(w)).toEqual(['Nom', 'Type', 'Taille'])
    expect(w.findAll('[role="separator"]')).toHaveLength(3)
    expect(w.get('[data-testid="resize-kind"]').attributes('aria-label')).toBe('Redimensionner la colonne Type')
  })

  it('masque une colonne depuis le menu Colonnes et mémorise le choix', async () => {
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    await openMenu(w)
    // la colonne non masquable n'est pas proposée
    expect([...document.body.querySelectorAll('[role="menuitemcheckbox"]')].map(e => e.textContent?.trim())).toEqual(['Type', 'Taille'])
    menuItem('Type').click()
    await settle()
    expect(headers(w)).toEqual(['Nom', 'Taille'])
    expect(JSON.parse(localStorage.getItem(KEY)!)).toEqual({ hidden: ['kind'], widths: {} })
  })

  it('relit les choix enregistrés et ignore les valeurs invalides', async () => {
    localStorage.setItem(KEY, JSON.stringify({ hidden: ['size', 3], widths: { kind: 240, name: 'x', size: 5 } }))
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    expect(headers(w)).toEqual(['Nom', 'Type'])
    expect(w.find('[data-testid="resize-size"]').exists()).toBe(false)
    const th = w.findAll('th')[1]!.element as HTMLElement
    expect(th.style.width).toBe('240px')
  })

  it('ne restaure jamais une colonne non masquable ni toutes les colonnes masquées', async () => {
    localStorage.setItem(KEY, JSON.stringify({ hidden: ['name', 'inconnue', 'kind'], widths: { size: 5, kind: 99999 } }))
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    expect(headers(w)).toEqual(['Nom', 'Taille'])
    expect((w.findAll('th')[1]!.element as HTMLElement).style.width).toBe('72px')
  })

  it('redimensionne au clavier, revient à la largeur automatique au double-clic', async () => {
    localStorage.setItem(KEY, JSON.stringify({ hidden: [], widths: { kind: 200 } }))
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    const handle = w.get('[data-testid="resize-kind"]')
    await handle.trigger('keydown', { key: 'ArrowRight' })
    await handle.trigger('keydown', { key: 'ArrowRight' })
    expect(JSON.parse(localStorage.getItem(KEY)!).widths).toEqual({ kind: 232 })
    expect((w.findAll('th')[1]!.element as HTMLElement).style.width).toBe('232px')
    await handle.trigger('dblclick')
    expect(JSON.parse(localStorage.getItem(KEY)!).widths).toEqual({})
    expect((w.findAll('th')[1]!.element as HTMLElement).style.width).toBe('')
  })

  it('rétablit l’affichage par défaut', async () => {
    localStorage.setItem(KEY, JSON.stringify({ hidden: ['kind'], widths: { size: 300 } }))
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    await openMenu(w)
    const reset = [...document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')].find(e => e.textContent?.includes('Rétablir'))!
    reset.click()
    await settle()
    expect(headers(w)).toEqual(['Nom', 'Type', 'Taille'])
    expect(localStorage.getItem(KEY)).toBeNull()
  })

  it('ne laisse pas masquer la dernière colonne visible', async () => {
    const two = [columns[1]!, columns[2]!]
    localStorage.setItem(KEY, JSON.stringify({ hidden: ['kind'], widths: {} }))
    const w = await mountIn(DataTable, { props: { data: rows, columns: two, storageKey: 'essai' } })
    await settle()
    await openMenu(w)
    expect(menuItem('Taille').hasAttribute('data-disabled')).toBe(true)
  })
})

describe('DataTable : glissement et petit écran', () => {
  function pointer(type: string, clientX: number): Event {
    const e = new MouseEvent(type, { bubbles: true, cancelable: true, clientX, button: 0 })
    return e
  }

  it('élargit une colonne en faisant glisser sa poignée, puis mémorise la largeur', async () => {
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    const handle = w.get('[data-testid="resize-kind"]').element
    handle.dispatchEvent(pointer('pointerdown', 100))
    expect(document.body.classList.contains('cursor-col-resize')).toBe(true)
    window.dispatchEvent(pointer('pointermove', 300))
    await settle()
    expect((w.findAll('th')[1]!.element as HTMLElement).style.width).toBe('200px')
    expect(localStorage.getItem(KEY)).toBeNull()
    window.dispatchEvent(pointer('pointerup', 300))
    expect(document.body.classList.contains('cursor-col-resize')).toBe(false)
    expect(JSON.parse(localStorage.getItem(KEY)!).widths).toEqual({ kind: 200 })
    // après le relâchement, un mouvement ne change plus rien
    window.dispatchEvent(pointer('pointermove', 900))
    await settle()
    expect((w.findAll('th')[1]!.element as HTMLElement).style.width).toBe('200px')
  })

  it('ignore un autre bouton que le principal, et arrête le geste si la table disparaît', async () => {
    const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai' } })
    await settle()
    const handle = w.get('[data-testid="resize-size"]').element
    handle.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, clientX: 0, button: 2 }))
    expect(document.body.classList.contains('cursor-col-resize')).toBe(false)
    handle.dispatchEvent(pointer('pointerdown', 0))
    expect(document.body.classList.contains('cursor-col-resize')).toBe(true)
    w.unmount()
    expect(document.body.classList.contains('cursor-col-resize')).toBe(false)
    expect(JSON.parse(localStorage.getItem(KEY)!).widths).toEqual({})
  })

  it('sur petit écran sans choix enregistré, masque les colonnes secondaires, y compris après « Rétablir »', async () => {
    const original = window.matchMedia
    window.matchMedia = vi.fn().mockReturnValue({ matches: true }) as unknown as typeof window.matchMedia
    try {
      const w = await mountIn(DataTable, { props: { data: rows, columns, storageKey: 'essai', compactHidden: ['size'] } })
      await settle()
      expect(headers(w)).toEqual(['Nom', 'Type'])
      await openMenu(w)
      menuItem('Taille').click()
      await settle()
      expect(headers(w)).toEqual(['Nom', 'Type', 'Taille'])
      const reset = [...document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')].find(e => e.textContent?.includes('Rétablir'))!
      reset.click()
      await settle()
      expect(headers(w)).toEqual(['Nom', 'Type'])
    }
    finally {
      window.matchMedia = original
    }
  })

  it('colonne passée à la ligne : classe propre, et rend un en-tête fourni comme fonction', async () => {
    const fnCols = [
      { id: 'name', header: () => h('i', 'Nom calculé'), cell: ({ row }: { row: { original: Row } }) => row.original.name },
      { id: 'kind', header: 'Type', meta: { class: { td: () => 'ma-classe' } }, cell: ({ row }: { row: { original: Row } }) => row.original.kind },
    ] as unknown as TableColumn<unknown>[]
    const w = await mountIn(DataTable, { props: { data: rows, columns: fnCols, storageKey: 'essai', wrap: ['name'] } })
    await settle()
    expect(headers(w)).toEqual(['Nom calculé', 'Type'])
    const tds = w.findAll('tbody tr')[0]!.findAll('td')
    expect(tds[0]!.classes()).toContain('min-w-40')
    expect(tds[1]!.classes()).toContain('ma-classe')
    expect(w.get('[data-testid="resize-name"]').attributes('aria-label')).toBe('Redimensionner la colonne name')
  })
})

describe('préférences de table', () => {
  it('ignore un enregistrement illisible et survit à un stockage indisponible', () => {
    localStorage.setItem(KEY, '{pas du json')
    expect(readTablePrefs('essai')).toBeNull()
    localStorage.setItem(KEY, JSON.stringify({ hidden: 'x', widths: null }))
    expect(readTablePrefs('essai')).toEqual({ hidden: [], widths: {} })
    const spy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('quota')
    })
    expect(() => writeTablePrefs('essai', { hidden: [], widths: {} })).not.toThrow()
    spy.mockRestore()
    writeTablePrefs('essai', null)
    expect(localStorage.getItem(KEY)).toBeNull()
  })
})

describe('page Analyses', () => {
  it('prend toute la largeur et propose le menu Colonnes', async () => {
    setUser('viewer')
    route('GET', '/api/scans', () => ({ items: [], total: 0 }))
    const w = await mountIn(ScansPage)
    await settle()
    expect(w.find('.max-w-6xl').exists()).toBe(false)
    expect(w.find('.max-w-none').exists()).toBe(true)
    expect(w.find('[data-testid="table-columns"]').exists()).toBe(true)
  })
})
