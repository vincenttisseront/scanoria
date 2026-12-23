// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Coque de l'application React : menu par rôle, badges, applications des
// modules, groupes mémorisés, compte, affichage et langue.

import { fireEvent } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { safeAppUrl } from '#ui/shell/Shell'
import { buildNav } from '#ui/shell/nav'
import { translate } from '#ui/lib/i18n'
import { callsTo, renderApp, route, screen, settle, user } from './helpers'

const CATALOG = {
  modules: [
    { id: 'sonarqube', name: 'SonarQube', update_available: '26.2', installed: { type: 'service', enabled: true, status: 'healthy', route: { hostname: 'sonarqube', url: 'https://sonarqube.analyse.exemple.test/' } } },
    { id: 'dtrack', name: 'Dependency-Track', update_available: null, installed: { type: 'service', enabled: true, status: 'unhealthy', route: { hostname: 'dtrack', url: 'https://dtrack.analyse.exemple.test/' } } },
    { id: 'gitleaks', name: 'gitleaks', update_available: null, installed: null },
  ],
  operations: [{ kind: 'install', finished_at: null, items: [{ state: 'ok' }, { state: 'running' }] }],
}

function labels(sections: ReturnType<typeof buildNav>): string[] {
  return sections.flatMap(s => s.entries.flatMap(e => e.kind === 'link' ? [e.href] : e.items.map(i => i.href)))
}

describe('menu', () => {
  const t = (k: string) => translate('fr', k)
  const base = { t, pendingExceptions: 0, serviceApps: [] }

  it('filtre les entrées par rôle', () => {
    const viewer = labels(buildNav({ ...base, path: '/', can: r => r === 'viewer' }))
    expect(viewer).toContain('/help/glossary')
    expect(viewer).not.toContain('/system/users')
    expect(viewer).not.toContain('/system/audit')
    const admin = labels(buildNav({ ...base, path: '/', can: () => true }))
    expect(admin).toContain('/system/users')
    expect(admin).toContain('/findings/approvals')
  })

  it('marque la page active et ses sous-pages, pas les pages voisines', () => {
    const nav = buildNav({ ...base, path: '/scans/42', can: () => true })
    const all = nav.flatMap(s => s.entries.flatMap(e => e.kind === 'link' ? [e] : e.items))
    expect(all.find(e => e.href === '/scans')?.active).toBe(true)
    expect(all.find(e => e.href === '/scans/health')?.active).toBe(false)
    const sys = buildNav({ ...base, path: '/system/tls', can: () => true }).flatMap(s => s.entries.flatMap(e => e.kind === 'link' ? [e] : e.items))
    expect(sys.find(e => e.href === '/system')?.active).toBe(false)
    expect(sys.find(e => e.href === '/system/tls')?.active).toBe(true)
  })

  it('n’accepte que des applications en https sous le nom du module', () => {
    expect(safeAppUrl({ hostname: 'sonarqube', url: 'https://sonarqube.analyse.exemple.test/' })).toBe('https://sonarqube.analyse.exemple.test/')
    expect(safeAppUrl({ hostname: 'sonarqube', url: 'http://sonarqube.analyse.exemple.test/' })).toBeNull()
    expect(safeAppUrl({ hostname: 'sonarqube', url: 'https://autre.exemple.test/' })).toBeNull()
    expect(safeAppUrl({ hostname: 'sonarqube', url: 'https://u:p@sonarqube.exemple.test/' })).toBeNull()
    expect(safeAppUrl({ hostname: 'sonarqube', url: 'pas une adresse' })).toBeNull()
    expect(safeAppUrl(null)).toBeNull()
  })
})

describe('coque', () => {
  it('affiche le menu, les badges et les applications saines des modules', async () => {
    route('GET', '/api/catalog', () => CATALOG)
    route('GET', '/api/exceptions/pending-count', () => ({ count: 3 }))
    const { container } = await renderApp('/help/glossary', { user: user('admin') })
    expect(screen.getByRole('navigation')).not.toBeNull()
    expect(container.textContent).toContain('1/2')
    const app = container.querySelector('a[href="https://sonarqube.analyse.exemple.test/"]')
    expect(app?.getAttribute('target')).toBe('_blank')
    expect(container.querySelector('a[href="https://dtrack.analyse.exemple.test/"]')).toBeNull()
    expect(callsTo('GET', '/api/exceptions/pending-count')).toHaveLength(1)
  })

  it('un lecteur ne demande pas le compteur des exceptions', async () => {
    route('GET', '/api/catalog', () => ({ modules: [] }))
    await renderApp('/help/glossary', { user: user('viewer') })
    expect(callsTo('GET', '/api/exceptions/pending-count')).toHaveLength(0)
  })

  it('mémorise les groupes ouverts du menu', async () => {
    route('GET', '/api/catalog', () => ({ modules: [] }))
    await renderApp('/help/glossary', { user: user('admin') })
    const toggles = screen.getAllByRole('button', { name: /Suivi/ })
    fireEvent.click(toggles[0]!)
    await settle()
    expect(JSON.parse(localStorage.getItem('scanoria.nav.open') ?? '[]')).toContain('follow')
  })

  it('déconnecte et renvoie vers la connexion', async () => {
    route('GET', '/api/catalog', () => ({ modules: [] }))
    route('POST', '/api/auth/logout', () => ({ ok: true }))
    route('GET', '/api/about', () => ({ version: '0.1.0', license: 'AGPL-3.0-or-later', source_url: null }))
    route('GET', '/api/auth/providers', () => ({ ldap: false, oidc: [] }))
    const { assign } = await renderApp('/help/glossary', { user: user('viewer') })
    fireEvent.click(screen.getByRole('button', { name: /alice/ }))
    await settle()
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Se déconnecter' }))
    await settle()
    expect(callsTo('POST', '/api/auth/logout')[0]?.method).toBe('POST')
    // La connexion est servie par React (1.2.11) : navigation sans rechargement.
    expect(await screen.findByRole('heading', { level: 1, name: 'Connexion' })).toBeTruthy()
    expect(screen.queryByRole('navigation')).toBeNull()
    expect(assign).not.toHaveBeenCalled()
  })

  it('change la langue et l’enregistre dans le compte', async () => {
    route('GET', '/api/catalog', () => ({ modules: [] }))
    route('PATCH', '/api/account', () => ({ ok: true }))
    const { container } = await renderApp('/help/glossary', { user: user('viewer') })
    fireEvent.click(screen.getByRole('combobox', { name: 'Langue' }))
    await settle()
    fireEvent.click(await screen.findByRole('option', { name: 'English' }))
    await settle()
    expect(container.textContent).toContain('Glossary')
    expect(callsTo('PATCH', '/api/account')[0]?.body).toEqual({ locale: 'en' })
    expect(document.cookie).toContain('scanoria_locale=en')
  })

  it('choisit le thème sombre et le mémorise comme la console Vue', async () => {
    route('GET', '/api/catalog', () => ({ modules: [] }))
    await renderApp('/help/glossary', { user: user('viewer') })
    fireEvent.click(screen.getByRole('button', { name: 'Affichage' }))
    await settle()
    fireEvent.click(await screen.findByRole('menuitemradio', { name: 'Sombre' }))
    await settle()
    expect(localStorage.getItem('nuxt-color-mode')).toBe('dark')
    fireEvent.click(screen.getByRole('button', { name: 'Affichage' }))
    await settle()
    fireEvent.click(await screen.findByRole('menuitemradio', { name: 'Compacte' }))
    await settle()
    expect(localStorage.getItem('scanoria.density')).toBe('compact')
  })
})

describe('thème de la console', () => {
  it('reprend le thème scanoria et l’entrée Veille du menu', async () => {
    const { container } = await renderApp('/system/about')
    expect(container.querySelector('[data-astryx-theme="scanoria"]') ?? document.querySelector('[data-astryx-theme="scanoria"]')).not.toBeNull()
    expect(container.querySelector('nav a[href="/veille"]')).not.toBeNull()
  })
})
