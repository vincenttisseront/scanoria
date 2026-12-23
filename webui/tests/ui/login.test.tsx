// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page de connexion servie par React (1.2.11) : identifiant et mot de passe,
// « next » interne seulement, erreurs, fournisseurs OIDC et annuaire, retour
// du fournisseur d'identité, pied de page (licence, code source).

import { fireEvent } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { nextPath } from '#ui/pages/Login'
import { apiFail, callsTo, renderApp, route, screen, settle, user } from './helpers'

const ABOUT = { product: 'Scanoria', version: '0.1.0', license: 'AGPL-3.0-or-later', source_url: 'https://github.com/exemple/scanoria/tree/v0.1.0' }
const NO_PROVIDERS = { ldap: false, oidc: [] }
const SIGNED_IN = { authenticated: true, csrf: 'c', address: null, user: user('admin') }

function fill(username: string, password: string) {
  fireEvent.change(screen.getByLabelText('Identifiant'), { target: { value: username } })
  fireEvent.change(screen.getByLabelText('Mot de passe'), { target: { value: password } })
}

async function submit(container: HTMLElement) {
  fireEvent.submit(container.querySelector('form')!)
  await settle()
}

describe('connexion', () => {
  it('connecte, relit la session et suit « next » interne ; titre, pied de page sans menu', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    route('POST', '/api/auth/login', () => ({ ok: true, csrf: 'c' }))
    route('GET', '/api/auth/session', () => SIGNED_IN)
    const { container, assign } = await renderApp('/login?next=/updates', { user: null })
    expect(document.title).toBe('Connexion · Scanoria')
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Connexion')
    expect(screen.queryByRole('navigation')).toBeNull()
    expect(container.querySelector('[data-testid="login-footer"]')?.textContent).toContain('Version 0.1.0')
    expect(container.querySelector(`a[href="${ABOUT.source_url}"]`)).not.toBeNull()
    fill(' alice ', 'un-mot-de-passe-long')
    await submit(container)
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith('/updates'))
    expect(callsTo('POST', '/api/auth/login')[0]!.body).toEqual({ username: 'alice', password: 'un-mot-de-passe-long' })
    expect(callsTo('GET', '/api/auth/session').length).toBeGreaterThan(0)
  })

  it('« next » externe ignoré ; échec affiché, focalisé, mot de passe effacé ; anglais', async () => {
    route('GET', '/api/about', () => ({ ...ABOUT, source_url: null }))
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    route('POST', '/api/auth/login', () => apiFail(401, 'E_INVALID_CREDENTIALS'))
    const { container, assign } = await renderApp('/login?next=//exemple.test', { user: null, locale: 'en' })
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Sign in')
    expect(container.querySelector('a[href="/system/about"]')).not.toBeNull()
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'mauvais-mot-de-passe' } })
    await submit(container)
    const alert = container.querySelector('[data-testid="login-error"]')
    expect(alert?.textContent).toContain('Wrong username or password')
    expect(document.activeElement).toBe(alert)
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('')
    expect(assign).not.toHaveBeenCalled()
  })

  it('champs vides : message sans appel à l’API', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    const { container } = await renderApp('/login', { user: null })
    await submit(container)
    expect(container.textContent).toContain('Saisissez votre identifiant et votre mot de passe.')
    expect(callsTo('POST', '/api/auth/login')).toHaveLength(0)
  })

  it('déjà connecté : renvoie vers « next »', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    const { assign } = await renderApp('/login?next=/projects', { user: user('viewer') })
    expect(assign).toHaveBeenCalledWith('/projects')
  })

  it('« next » : chemin interne seulement', () => {
    expect(nextPath('/scans/3?x=1')).toBe('/scans/3?x=1')
    expect(nextPath('//exemple.test')).toBe('/')
    expect(nextPath('/\\exemple.test')).toBe('/')
    expect(nextPath('https://exemple.test')).toBe('/')
    expect(nextPath(null)).toBe('/')
    // Le navigateur retire tabulations et fins de ligne : « /\t/hôte » deviendrait « //hôte ».
    expect(nextPath('/\t/exemple.test')).toBe('/')
    expect(nextPath('/\n/exemple.test')).toBe('/')
    expect(nextPath('/api/auth/logout')).toBe('/')
    expect(nextPath('/login')).toBe('/')
    expect(nextPath('/login?next=/x')).toBe('/')
    expect(nextPath('/loginx')).toBe('/loginx')
  })

  it('« next » avec tabulation encodée : connexion puis retour à l’accueil', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    route('POST', '/api/auth/login', () => ({ ok: true, csrf: 'c' }))
    route('GET', '/api/auth/session', () => SIGNED_IN)
    const { container, assign } = await renderApp('/login?next=%2F%09%2Fexemple.test', { user: null })
    fill('alice', 'un-mot-de-passe-long')
    await submit(container)
    // L'accueil est une page React : le routeur l'ouvre sans recharger, et rien ne part vers un autre hôte.
    await vi.waitFor(() => expect(callsTo('GET', '/api/dashboard/health').length).toBeGreaterThan(0))
    expect(assign).not.toHaveBeenCalled()
  })

  it('erreur répétée : reprend le focus à chaque envoi', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    const { container } = await renderApp('/login', { user: null })
    await submit(container)
    const alert = container.querySelector('[data-testid="login-error"]') as HTMLElement
    expect(document.activeElement).toBe(alert)
    screen.getByLabelText('Identifiant').focus()
    await submit(container)
    expect(document.activeElement).toBe(container.querySelector('[data-testid="login-error"]'))
  })
})

describe('connexion : fournisseurs d’identité', () => {
  it('un bouton par fournisseur OIDC actif, « next » transmis ; indication d’annuaire', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => ({ ldap: true, oidc: [{ id: 'p-oidc', name: 'sso', label: 'SSO entreprise' }] }))
    const { container, assign } = await renderApp('/login?next=/projects', { user: null })
    expect(container.querySelector('[data-testid="login-ldap-hint"]')).not.toBeNull()
    const sso = container.querySelectorAll('[data-testid="login-sso"]')
    expect(sso).toHaveLength(1)
    expect(sso[0]!.textContent).toContain('Se connecter avec SSO entreprise')
    fireEvent.click(sso[0]!)
    expect(assign).toHaveBeenCalledWith('/api/auth/oidc/p-oidc/start?next=%2Fprojects')
  })

  it('sans fournisseur : aucun bouton ni indication', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    const { container } = await renderApp('/login', { user: null })
    expect(container.querySelector('[data-testid="login-ldap-hint"]')).toBeNull()
    expect(container.querySelectorAll('[data-testid="login-sso"]')).toHaveLength(0)
  })

  it('retour du fournisseur : session relue puis « next »', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    route('GET', '/api/auth/session', () => SIGNED_IN)
    const { assign } = await renderApp('/login?sso=ok&next=/projects', { user: null })
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith('/projects'))
  })

  it('retour sans session, refus et erreur expliqués', async () => {
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => NO_PROVIDERS)
    route('GET', '/api/auth/session', () => ({ authenticated: false }))
    const ok = await renderApp('/login?sso=ok&next=/projects', { user: null })
    await vi.waitFor(() => expect(ok.container.textContent).toContain('La connexion par le fournisseur d’identité a échoué'))
    expect(ok.assign).not.toHaveBeenCalled()
    ok.unmount()
    const denied = await renderApp('/login?sso=denied', { user: null })
    expect(denied.container.textContent).toContain('Connexion refusée : votre compte n’a aucun rôle')
    denied.unmount()
    const error = await renderApp('/login?sso=error', { user: null })
    expect(error.container.textContent).toContain('a échoué')
  })
})
