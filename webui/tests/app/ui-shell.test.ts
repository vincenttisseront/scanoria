// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Interface (1.1) : préférences d'affichage (thème, densité), glossaire et
// info-bulles, messages d'erreur actionnables, recherche globale (Ctrl+K).

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { defineComponent, h, type Component } from 'vue'
import { UApp } from '#components'
import { apiFail, bodyText, callsTo, clearBody, mountIn, resetApi, route, setLocale, settle, setupComponent, setUser } from './helpers'
import ErrorAlert from '~/components/ErrorAlert.vue'
import GlossaryTerm from '~/components/GlossaryTerm.vue'
import GlobalSearch from '~/components/GlobalSearch.vue'
import GlossaryPage from '~/pages/help/glossary.vue'
import { GLOSSARY_TERMS } from '~/utils/glossary'
import { readRecents, rememberRecent, RECENT_MAX } from '~/utils/palette'

const { toastAdd, navigate } = vi.hoisted(() => ({ toastAdd: vi.fn(), navigate: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))
mockNuxtImport('navigateTo', () => navigate)

/** Monte dans UApp (fournisseur des info-bulles, comme app.vue). */
function inApp(component: Component, props: Record<string, unknown> = {}) {
  return mountIn(defineComponent({
    setup: () => () => h(UApp, null, { default: () => h(component, props) }),
  }))
}

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
  navigate.mockReset()
  setUser('operator')
})
afterEach(() => {
  resetApi()
  clearBody()
  document.documentElement.classList.remove('density-compact')
  try {
    localStorage.removeItem('scanoria.density')
  }
  catch {
    // sans conséquence
  }
})

describe('préférences d’affichage', () => {
  it('la densité compacte pose la classe sur <html> et se mémorise', async () => {
    const holder: { value?: ReturnType<typeof useDisplayPrefs> } = {}
    await mountIn(setupComponent(() => useDisplayPrefs(), holder))
    expect(holder.value!.density.value).toBe('comfortable')
    holder.value!.setDensity('compact')
    expect(document.documentElement.classList.contains('density-compact')).toBe(true)
    expect(localStorage.getItem('scanoria.density')).toBe('compact')
    holder.value!.setDensity('comfortable')
    expect(document.documentElement.classList.contains('density-compact')).toBe(false)
  })

  it('le thème suit le système par défaut et se choisit', async () => {
    const holder: { value?: ReturnType<typeof useDisplayPrefs> } = {}
    await mountIn(setupComponent(() => useDisplayPrefs(), holder))
    holder.value!.theme.value = 'dark'
    expect(useColorMode().preference).toBe('dark')
    expect(holder.value!.theme.value).toBe('dark')
    holder.value!.theme.value = 'system'
    expect(useColorMode().preference).toBe('system')
  })
})

describe('glossaire', () => {
  it('un terme ouvre la page Glossaire et porte sa définition', async () => {
    await inApp(GlossaryTerm, { term: 'epss' })
    const link = document.body.querySelector('[data-testid="glossary-epss"]')!
    expect(link.getAttribute('href')).toBe('/help/glossary#epss')
    expect(link.textContent).toContain('EPSS')
  })

  it('la page liste chaque terme et se filtre', async () => {
    await inApp(GlossaryPage)
    await settle()
    expect(document.body.querySelectorAll('[data-testid^="term-"]').length).toBe(GLOSSARY_TERMS.length)
    const input = document.body.querySelector('input') as HTMLInputElement
    input.value = 'exploit'
    input.dispatchEvent(new Event('input'))
    await settle()
    const shown = Array.from(document.body.querySelectorAll('[data-testid^="term-"]')).map(e => e.id)
    expect(shown).toContain('kev')
    expect(shown).not.toContain('sarif')
  })
})

describe('erreurs actionnables', () => {
  it('affiche cause, action, commande de diagnostic et lien d’aide', async () => {
    await inApp(ErrorAlert, { code: 'E_HELPER_BUSY', title: 'Le service système est occupé.' })
    const text = bodyText()
    expect(text).toContain('Cause probable')
    expect(text).toContain('Que faire')
    expect(document.body.querySelector('[data-testid="error-command"]')!.textContent).toContain('journalctl -u scanoria-helper')
    expect(document.body.querySelector('a[href^="/docs/GUIDE-ADMINISTRATION.md#"]')).not.toBeNull()
  })

  it('reste un simple message pour un code sans aide', async () => {
    await inApp(ErrorAlert, { code: 'E_INCONNU', title: 'Refusé.' })
    expect(bodyText()).toContain('Refusé.')
    expect(bodyText()).not.toContain('Cause probable')
  })

  it('les notifications d’erreur portent la cause et un bouton d’aide', async () => {
    const holder: { value?: ReturnType<typeof useApi> } = {}
    await mountIn(setupComponent(() => useApi(), holder))
    route('GET', '/api/test-error', () => apiFail(503, 'E_UNAVAILABLE'))
    const err = await holder.value!.api('/api/test-error').catch((e: unknown) => e)
    const toast = holder.value!.errorToast(err)
    expect(toast.title).toBe('La console démarre, réessayez dans un instant.')
    expect(toast.description).toContain('redémarre')
    expect(toast.actions?.[0]?.label).toBe('Aide')
    toast.actions![0]!.onClick()
    expect(navigate).toHaveBeenCalledWith('/docs/GUIDE-ADMINISTRATION.md#10-2-journaux')
  })
})

describe('recherche globale', () => {
  it('propose pages, projets, analyses, glossaire et résultats trouvés côté serveur', async () => {
    route('GET', '/api/projects', () => ({ items: [{ id: 'p1', name: 'equipe/app', slug: 'equipe-app', repo_full_name: 'equipe/app' }] }))
    route('GET', '/api/scans', () => ({ items: [{ id: 's1', project_name: 'equipe/app', number: 7, ref: 'main' }] }))
    route('GET', '/api/findings', () => ({ items: [{ id: 'f1', title: 'Injection SQL', severity: 'high', project_name: 'equipe/app', path: 'src/db.ts' }] }))
    await inApp(GlobalSearch, { pages: [{ label: 'Projets', to: '/projects' }], open: true })
    await settle()
    expect(callsTo('GET', '/api/projects')).toHaveLength(1)
    // Fenêtre chargée à la demande (modale et palette de commandes).
    await vi.waitFor(() => expect(document.body.querySelector('input')).not.toBeNull())
    expect(bodyText()).toContain('equipe/app #7')
    const input = document.body.querySelector('input') as HTMLInputElement
    input.value = 'injection'
    input.dispatchEvent(new Event('input'))
    await new Promise(r => setTimeout(r, 400))
    await settle()
    expect(callsTo('GET', '/api/findings')[0]?.query).toMatchObject({ q: 'injection', limit: '6' })
    expect(bodyText()).toContain('Injection SQL')
  })
})

describe('palette de commandes', () => {
  afterEach(() => {
    try {
      localStorage.removeItem('scanoria.palette.recent')
    }
    catch {
      // sans conséquence
    }
  })

  async function openPalette() {
    route('GET', '/api/projects', () => ({ items: [
      { id: 'p1', name: 'equipe/app', slug: 'equipe-app', repo_full_name: 'equipe/app', archived_at: null },
      { id: 'p2', name: 'vieux', slug: 'vieux', repo_full_name: null, archived_at: '2026-01-01T00:00:00Z' },
    ] }))
    route('GET', '/api/scans', () => ({ items: [{ id: 's1', project_name: 'equipe/app', number: 7, ref: 'main', verdict: 'failed' }] }))
    await inApp(GlobalSearch, { pages: [{ label: 'Projets', to: '/projects' }], open: true })
    await settle()
    await vi.waitFor(() => expect(document.body.querySelector('input')).not.toBeNull())
  }
  const itemByText = (text: string) => [...document.body.querySelectorAll<HTMLElement>('[role="option"]')].find(e => e.textContent?.includes(text))

  it('propose les actions, le verdict des analyses, le thème, la langue et les raccourcis', async () => {
    await openPalette()
    const text = bodyText()
    expect(text).toContain('Lancer une analyse…')
    expect(text).toContain('Voir les résultats critiques et élevés')
    expect(text).toContain('Refusé')
    expect(text).toContain('Affichage et langue')
    expect(text).toContain('Passer la console en anglais')
    expect(document.body.querySelector('[data-testid="palette-footer"]')).not.toBeNull()
    // Raccourci « g p » affiché sur la page Projets.
    expect(itemByText('Projets')?.textContent).toMatch(/G\s*P/)
    // Administrateur seulement.
    expect(text).not.toContain('Installer un module')
  })

  it('« Lancer une analyse… » liste les projets actifs et ouvre la modale du projet', async () => {
    await openPalette()
    itemByText('Lancer une analyse…')!.click()
    await settle()
    await vi.waitFor(() => expect(document.body.querySelector('input')!.getAttribute('placeholder')).toBe('Choisir le projet à analyser…'))
    expect(itemByText('vieux')).toBeUndefined()
    itemByText('equipe/app')!.click()
    await settle()
    expect(navigate).toHaveBeenCalledWith('/projects/p1?launch=1')
  })

  it('un viewer n’a pas l’action de lancement', async () => {
    setUser('viewer')
    await openPalette()
    expect(bodyText()).not.toContain('Lancer une analyse…')
  })

  it('les éléments ouverts reviennent dans « Récents », sans adresse externe', async () => {
    localStorage.setItem('scanoria.palette.recent', JSON.stringify({ user: 1, items: [
      { kind: 'project', label: 'piégé', to: '//exemple.test/x' },
      { kind: 'project', label: 'piégé', to: '/\\exemple.test/x' },
      { kind: 'finding', label: 'Fuite de jeton', to: '/findings?finding=f9' },
    ] }))
    await openPalette()
    expect(bodyText()).toContain('Récents')
    expect(bodyText()).toContain('Fuite de jeton')
    expect(bodyText()).not.toContain('piégé')
    itemByText('equipe/app #7')!.click()
    await settle()
    expect(navigate).toHaveBeenCalledWith('/scans/s1')
    const stored = JSON.parse(localStorage.getItem('scanoria.palette.recent')!) as { user: number, items: { to: string }[] }
    expect(stored.user).toBe(1)
    expect(stored.items.map(r => r.to)).toEqual(['/scans/s1', '/findings?finding=f9'])
  })

  it('les récents d’un autre compte ne sont jamais affichés, et la déconnexion les efface', async () => {
    localStorage.setItem('scanoria.palette.recent', JSON.stringify({ user: 2, items: [{ kind: 'finding', label: 'Fuite de jeton', to: '/findings?finding=f9' }] }))
    await openPalette()
    expect(bodyText()).not.toContain('Fuite de jeton')
    const holder: { value?: ReturnType<typeof useSession> } = {}
    await mountIn(setupComponent(() => useSession(), holder))
    holder.value!.clear()
    expect(localStorage.getItem('scanoria.palette.recent')).toBeNull()
  })

  it('« g » puis « p » ouvre les projets, sauf derrière une boîte de dialogue', async () => {
    await inApp(GlobalSearch, { pages: [] })
    await settle()
    const press = (key: string) => window.dispatchEvent(new KeyboardEvent('keydown', { key }))
    press('g')
    press('p')
    expect(navigate).toHaveBeenCalledWith('/projects')
    navigate.mockReset()
    const dialog = document.createElement('div')
    dialog.setAttribute('role', 'dialog')
    document.body.appendChild(dialog)
    press('g')
    press('p')
    expect(navigate).not.toHaveBeenCalled()
    dialog.remove()
  })
})

describe('mémoire des récents', () => {
  it('borne la liste et dédoublonne', () => {
    for (let i = 0; i < 8; i++) rememberRecent(1, { kind: 'project', label: `p${i}`, to: `/projects/${i}` })
    rememberRecent(1, { kind: 'project', label: 'p3', to: '/projects/3' })
    rememberRecent(1, { kind: 'project', label: 'x', to: '/\\exemple.test' })
    rememberRecent(undefined, { kind: 'project', label: 'y', to: '/projects/y' })
    expect(readRecents(undefined)).toEqual([])
    expect(readRecents(2)).toEqual([])
    const r = readRecents(1)
    expect(r).toHaveLength(RECENT_MAX)
    expect(r[0]!.to).toBe('/projects/3')
    expect(new Set(r.map(x => x.to)).size).toBe(RECENT_MAX)
    localStorage.removeItem('scanoria.palette.recent')
  })
  it('ignore un stockage illisible', () => {
    localStorage.setItem('scanoria.palette.recent', '{pas du json')
    expect(readRecents(1)).toEqual([])
    localStorage.removeItem('scanoria.palette.recent')
  })
})
