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
