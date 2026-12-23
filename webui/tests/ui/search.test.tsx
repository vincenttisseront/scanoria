// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Palette de commandes de l'application React : ouverture, contenu par rôle,
// recherche locale et côté serveur, éléments récents et raccourcis « g ».

import { act, fireEvent, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { fold, matches } from '#ui/shell/GlobalSearch'
import { apiFail, callsTo, renderApp, route, screen, settle, user } from './helpers'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const FINDING = '31111111-1111-4111-8111-111111111111'

beforeEach(() => {
  localStorage.clear()
  route('GET', '/api/projects', () => ({
    items: [
      { id: PROJECT, name: 'demo-api', slug: 'demo-api', repo_full_name: 'equipe/demo-api', archived_at: null },
      { id: 'vieux', name: 'demo-archive', slug: 'demo-archive', archived_at: '2026-01-01T00:00:00Z' },
    ],
  }))
  route('GET', '/api/scans', () => ({
    items: [
      { id: 's1', project_name: 'demo-api', number: 12, ref: 'main', verdict: 'failed' },
      { id: 's2', project_name: 'demo-api', number: 13, ref: 'dev', verdict: null },
    ],
  }))
  route('GET', '/api/findings', () => ({
    items: [{ id: FINDING, title: 'Injection SQL possible', severity: 'high', project_name: 'demo-api', path: 'src/db.ts' }],
  }))
})

const palette = () => screen.getByRole('combobox', { name: 'Rechercher…', hidden: true })
/** Entrées de la palette seulement : le choix de la langue a aussi ses options. */
const entries = () => within(palette().closest('dialog')!).queryAllByRole('option', { hidden: true })
const options = () => entries().map(o => o.textContent ?? '')

async function open(role: 'viewer' | 'operator' | 'admin' = 'admin') {
  const r = await renderApp('/help/glossary', { user: user(role) })
  fireEvent.keyDown(window, { key: 'k', ctrlKey: true })
  await settle()
  return r
}

async function type(text: string) {
  fireEvent.change(palette(), { target: { value: text } })
  await act(async () => {
    await new Promise(r => setTimeout(r, 320))
  })
}

async function choose(text: string) {
  const option = await waitFor(() => {
    const found = entries().find(o => o.textContent?.includes(text))
    if (!found) throw new Error(`« ${text} » absent : ${options().join(' | ')}`)
    return found
  })
  fireEvent.click(option)
  await settle()
}

describe('correspondance', () => {
  it('ignore les accents et la casse, et cherche chaque mot', () => {
    expect(fold('Résultats')).toBe('resultats')
    expect(matches('resultats', 'Résultats')).toBe(true)
    expect(matches('api main', 'demo-api #12', 'main')).toBe(true)
    expect(matches('api dev', 'demo-api #12', 'main')).toBe(false)
  })
})

describe('palette', () => {
  it('s’ouvre par le bouton du menu et liste pages, projets et analyses', async () => {
    await renderApp('/help/glossary', { user: user('admin') })
    fireEvent.click(screen.getByTestId('search-button'))
    await settle()
    const all = options().join('\n')
    expect(all).toContain('equipe/demo-api')
    expect(all).toContain('demo-api #12')
    expect(all).toContain('Ajouter un projet')
    expect(all).toContain('Veille')
    expect(callsTo('GET', '/api/findings')).toHaveLength(0)
  })

  it('ne propose pas les actions hors du rôle', async () => {
    await open('viewer')
    const all = options().join('\n')
    expect(all).not.toContain('Ajouter un projet')
    expect(all).not.toContain('Utilisateurs')
    expect(all).toContain('Projets')
  })

  it('ouvre un projet et le garde dans les éléments récents', async () => {
    const { assign, unmount } = await open()
    await type('demo-api')
    fireEvent.click(entries().filter(o => o.textContent?.includes('equipe/demo-api')).at(-1)!)
    await settle()
    expect(assign).toHaveBeenLastCalledWith(`/projects/${PROJECT}`)
    unmount()
    await open()
    expect(options()[0]).toContain('demo-api')
  })

  it('cherche les résultats côté serveur dès 3 caractères', async () => {
    const { assign } = await open()
    await type('in')
    expect(callsTo('GET', '/api/findings')).toHaveLength(0)
    await type('inj')
    const url = callsTo('GET', '/api/findings')[0]!.url
    expect(url).toContain('q=inj')
    expect(url).toContain('limit=6')
    await choose('Injection SQL possible')
    expect(assign).toHaveBeenLastCalledWith(`/findings?finding=${FINDING}`)
  })

  it('garde les correspondances locales si la recherche serveur échoue', async () => {
    route('GET', '/api/findings', () => apiFail(500, 'E_INTERNAL'))
    await open()
    await type('veille')
    expect(options().join('\n')).toContain('Veille')
  })

  it('change le thème et la densité depuis la palette', async () => {
    await open()
    await type('compact')
    await choose('compact')
    expect(document.documentElement.style.fontSize).toBe('87.5%')
    fireEvent.keyDown(window, { key: 'k', metaKey: true })
    await settle()
    await type('sombre')
    await choose('sombre')
    expect(localStorage.getItem('nuxt-color-mode')).toBe('dark')
  })
})

describe('raccourcis', () => {
  it('« g » puis une lettre ouvre une page, sauf pendant une saisie', async () => {
    const { assign, container } = await renderApp('/help/glossary')
    const input = container.querySelector('input')!
    fireEvent.keyDown(input, { key: 'g' })
    fireEvent.keyDown(input, { key: 'p' })
    fireEvent.keyDown(window, { key: 'p' })
    expect(assign).not.toHaveBeenCalled()
    fireEvent.keyDown(window, { key: 'g' })
    fireEvent.keyDown(window, { key: 'p' })
    expect(assign).toHaveBeenLastCalledWith('/projects')
  })
})

describe('menu replié', () => {
  const COOKIE = 'dashboard-sidebar-menu'
  const toggle = () => screen.getByRole('heading', { level: 1 }).parentElement!.querySelector('button')!

  it('se replie depuis la barre de titre et le retient dans le cookie de la console', async () => {
    await renderApp('/help/glossary')
    expect(screen.getByTestId('search-button').textContent).toContain('Rechercher')
    fireEvent.click(toggle())
    await settle()
    expect(decodeURIComponent(document.cookie)).toContain('"collapsed":true')
  })

  it('reste replié à la page suivante et se déplie', async () => {
    document.cookie = `${COOKIE}=${encodeURIComponent('{"size":22,"collapsed":true}')}; path=/`
    await renderApp('/help/glossary')
    expect(screen.getByTestId('search-button').textContent).not.toContain('Rechercher')
    fireEvent.click(toggle())
    await settle()
    expect(decodeURIComponent(document.cookie)).toContain('{"size":22,"collapsed":false}')
  })
})
