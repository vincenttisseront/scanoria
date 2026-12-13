// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Briques de l'application React : textes, appels à l'API, session, liens,
// lecture d'une ressource et garde de navigation.

import { render, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { REACT_ROUTES } from '#shared/ui-routes'
import { guard, PAGES } from '#ui/App'
import { ApiError, apiFetch, errorCode, errorStatus } from '#ui/lib/api'
import { initialLocale, interpolate, readLocaleCookie, translate } from '#ui/lib/i18n'
import { browser, ConsoleLink, goTo, registerNavigate } from '#ui/lib/link'
import { useSession } from '#ui/lib/session'
import { useQuery } from '#ui/lib/useQuery'
import { apiFail, callsTo, Providers, renderApp, route, session, settle, user } from './helpers'

describe('textes', () => {
  it('insère les valeurs, garde une variable inconnue, se replie sur le français', () => {
    expect(interpolate('Version {version}', { version: '1.2' })).toBe('Version 1.2')
    expect(interpolate('{a} et {b}', { a: 1 })).toBe('1 et {b}')
    expect(interpolate('sans', undefined)).toBe('sans')
    expect(translate('en', 'about.title')).toBe('About and license')
    expect(translate('fr', 'cle.absente')).toBe('cle.absente')
  })

  it('langue initiale : cookie, sinon navigateur, sinon français', () => {
    expect(readLocaleCookie()).toBeNull()
    vi.spyOn(navigator, 'language', 'get').mockReturnValue('en-US')
    expect(initialLocale()).toBe('en')
    vi.spyOn(navigator, 'language', 'get').mockReturnValue('de-DE')
    expect(initialLocale()).toBe('fr')
    document.cookie = 'scanoria_locale=en; path=/'
    expect(initialLocale()).toBe('en')
  })
})

describe('appels à l’API', () => {
  it('ajoute la requête, envoie le JSON et le jeton CSRF sur une écriture', async () => {
    route('POST', '/api/x', c => ({ got: c.body }))
    const out = await apiFetch<{ got: unknown }>('/api/x', { method: 'POST', body: { a: 1 }, query: { p: 'v', vide: '', n: null }, csrf: 'jeton' })
    expect(out.got).toEqual({ a: 1 })
    expect(callsTo('POST', '/api/x')[0]?.url).toBe('/api/x?p=v')
    const init = vi.mocked(fetch).mock.calls[0]?.[1] as RequestInit
    expect((init.headers as Record<string, string>)['x-csrf-token']).toBe('jeton')
  })

  it('erreur : statut et code du serveur ; réseau : sans statut', async () => {
    route('GET', '/api/err', () => apiFail(409, 'E_CONFLICT'))
    const err = await apiFetch('/api/err').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(errorStatus(err)).toBe(409)
    expect(errorCode(err)).toBe('E_CONFLICT')
    vi.mocked(fetch).mockRejectedValueOnce(new TypeError('failed'))
    const net = await apiFetch('/api/x').catch((e: unknown) => e)
    expect(errorStatus(net)).toBeUndefined()
    expect(errorCode(new Error('x'))).toBeUndefined()
  })

  it('réponse vide ou texte brut', async () => {
    route('GET', '/api/vide', () => undefined)
    expect(await apiFetch('/api/vide')).toBeNull()
    vi.mocked(fetch).mockResolvedValueOnce(new Response('brut', { status: 200 }))
    expect(await apiFetch('/api/brut')).toBe('brut')
  })
})

function withSession(initial = session(user('viewer'))) {
  return ({ children }: { children: ReactNode }) => <Providers initial={initial}>{children}</Providers>
}

describe('session', () => {
  it('401 : session effacée et retour à la connexion', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => {})
    route('GET', '/api/x', () => apiFail(401, 'E_UNAUTHENTICATED'))
    const { result } = renderHook(() => useSession(), { wrapper: withSession() })
    await expect(result.current.api('/api/x')).rejects.toBeInstanceOf(ApiError)
    await waitFor(() => expect(result.current.state.user).toBeNull())
    expect(assign).toHaveBeenCalledWith('/login')
  })

  it('mot de passe à changer : vers « Mon compte » ; message d’erreur traduit', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => {})
    route('GET', '/api/x', () => apiFail(403, 'E_PASSWORD_CHANGE_REQUIRED'))
    const { result } = renderHook(() => useSession(), { wrapper: withSession() })
    const err = await result.current.api('/api/x').catch((e: unknown) => e)
    expect(assign).toHaveBeenCalledWith('/account')
    expect(result.current.errorMessage(new ApiError(500, 'E_CODE_INCONNU', ''))).toBe('Une erreur est survenue. Réessayez.')
    expect(result.current.errorMessage(new ApiError(undefined, undefined, ''))).not.toBe('')
    expect(result.current.errorMessage(err)).not.toBe('')
  })

  it('charge la session au démarrage et applique la langue du compte', async () => {
    route('GET', '/api/auth/session', () => ({ authenticated: true, csrf: 'c', address: null, user: user('admin', { locale: 'en' }) }))
    const { result } = renderHook(() => useSession(), { wrapper: withSession({ loaded: false, user: null, csrf: null, address: null }) })
    await waitFor(() => expect(result.current.state.user?.role).toBe('admin'))
    expect(result.current.can('operator')).toBe(true)
    await waitFor(() => expect(document.documentElement.lang).toBe('en'))
    expect(callsTo('PATCH', '/api/account')).toHaveLength(0)
  })

  it('session absente ou illisible : non connecté', async () => {
    route('GET', '/api/auth/session', () => ({ authenticated: false }))
    const a = renderHook(() => useSession(), { wrapper: withSession({ loaded: false, user: null, csrf: null, address: null }) })
    await waitFor(() => expect(a.result.current.state.loaded).toBe(true))
    expect(a.result.current.can('viewer')).toBe(false)
    route('GET', '/api/auth/session', () => apiFail(500, 'E_INTERNAL'))
    const b = renderHook(() => useSession(), { wrapper: withSession({ loaded: false, user: null, csrf: null, address: null }) })
    await waitFor(() => expect(b.result.current.state.loaded).toBe(true))
    expect(b.result.current.state.user).toBeNull()
  })
})

describe('liens', () => {
  it('page migrée : routeur React ; page Vue ou externe : lien ordinaire', () => {
    const { container } = render(
      <Providers>
        <ConsoleLink href="/help/glossary">a</ConsoleLink>
        <ConsoleLink href="/scans">b</ConsoleLink>
        <ConsoleLink href="https://exemple.test/">c</ConsoleLink>
      </Providers>,
    )
    const links = container.querySelectorAll('a')
    expect(links[0]?.getAttribute('href')).toBe('/help/glossary')
    expect(links[1]?.getAttribute('href')).toBe('/scans')
    expect(links[2]?.getAttribute('href')).toBe('https://exemple.test/')
  })

  it('navigation programmée selon la page', () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => {})
    const nav = vi.fn()
    registerNavigate(nav)
    goTo('/help/glossary')
    goTo('/scans')
    goTo('//exemple.test/')
    registerNavigate(null)
    expect(nav).toHaveBeenCalledWith('/help/glossary')
    expect(assign.mock.calls.map(c => c[0])).toEqual(['/scans', '//exemple.test/'])
  })

  it('adresse inconnue de React : rechargée vers la console Vue', async () => {
    const { replace } = await renderApp('/scans?x=1')
    expect(replace).toHaveBeenCalledWith('/scans?x=1')
  })
})

describe('lecture d’une ressource', () => {
  it('attente, donnée, erreur, relecture', async () => {
    let fail = false
    const { result } = renderHook(() => useQuery('k', async () => {
      if (fail) throw new Error('x')
      return 42
    }))
    expect(result.current.status).toBe('pending')
    await waitFor(() => expect(result.current.data).toBe(42))
    fail = true
    await result.current.reload()
    await waitFor(() => expect(result.current.status).toBe('error'))
    expect(result.current.data).toBe(42)
  })

  it('clé nulle : rien n’est lu', async () => {
    const load = vi.fn(async () => 1)
    renderHook(() => useQuery(null, load))
    await settle()
    expect(load).not.toHaveBeenCalled()
  })
})

describe('garde de navigation', () => {
  it('rôle insuffisant : retour à l’accueil', () => {
    const s = { state: session(user('viewer')), can: (r: string) => r === 'viewer' } as unknown as Parameters<typeof guard>[1]
    expect(guard({ path: '/x', Component: () => null, role: 'admin' }, s, '/x')).toBe('/')
    expect(guard({ path: '/x', Component: () => null }, s, '/x')).toBeNull()
    const anon = { state: session(null), can: () => false } as unknown as Parameters<typeof guard>[1]
    expect(guard({ path: '/', Component: () => null }, anon, '/')).toBe('/login')
    // Chaque page React est servie par le serveur, et inversement.
    expect(PAGES.map(p => p.path).sort()).toEqual([...REACT_ROUTES].sort())
  })
})
