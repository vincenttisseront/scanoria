// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides des tests React : API simulée (fetch remplacé, appels enregistrés),
// rendu d'une page dans les mêmes fournisseurs que main.tsx, session donnée.

import { act, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import { vi } from 'vitest'
import { LayerProvider } from '@astryxdesign/core/Layer'
import { LinkProvider } from '@astryxdesign/core/Link'
import { Theme } from '@astryxdesign/core/theme'
import { themes, defaultThemeSlug } from '../../astryx-themes'
import { App } from '#ui/App'
import { I18nProvider, type Locale } from '#ui/lib/i18n'
import { browser, ConsoleLink } from '#ui/lib/link'
import { SessionProvider, type ClientUser, type SessionState } from '#ui/lib/session'
import { DisplayProvider } from '#ui/shell/display'
import type { Role } from '#shared/schemas'

type Handler = (call: Call) => unknown
interface Call { method: string, url: string, body: unknown }

const routes = new Map<string, Handler>()
export const calls: Call[] = []

/** Réponse d'erreur de l'API, au format de apiError (server/utils/http.ts). */
export class Fail {
  constructor(public status: number, public code: string, public reason?: string) {}
}
export const apiFail = (status: number, code: string, reason?: string) => new Fail(status, code, reason)

export function route(method: string, url: string, handler: Handler): void {
  routes.set(`${method} ${url}`, handler)
}

export function callsTo(method: string, url: string): Call[] {
  return calls.filter(c => c.method === method && c.url.split('?')[0] === url)
}

export function resetApi(): void {
  routes.clear()
  calls.length = 0
  vi.stubGlobal('fetch', vi.fn(async (input: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET'
    const body = typeof init.body === 'string' ? JSON.parse(init.body) as unknown : init.body
    const call = { method, url: input, body }
    calls.push(call)
    const handler = routes.get(`${method} ${input.split('?')[0]}`)
    if (!handler) return new Response(JSON.stringify({ data: { code: 'E_NOT_FOUND' } }), { status: 404 })
    const out = handler(call)
    if (out instanceof Fail) return new Response(JSON.stringify({ statusCode: out.status, data: { code: out.code, reason: out.reason } }), { status: out.status })
    return new Response(out === undefined ? '' : JSON.stringify(out), { status: 200 })
  }))
}

export function user(role: Role, over: Partial<ClientUser> = {}): ClientUser {
  return { id: 1, username: 'alice', display_name: null, role, locale: 'fr', must_change_password: false, ...over }
}

export function session(u: ClientUser | null, address: string | null = null): SessionState {
  return { loaded: true, user: u, csrf: u ? 'jeton-csrf' : null, address }
}

export function Providers({ children, path = '/', locale = 'fr', initial }: { children: ReactNode, path?: string, locale?: Locale, initial?: SessionState }) {
  return (
    <MemoryRouter initialEntries={[path]}>
      <I18nProvider locale={locale}>
        <DisplayProvider>
          {mode => (
            <Theme theme={themes[defaultThemeSlug]} mode={mode}>
              <LayerProvider>
                <LinkProvider component={ConsoleLink}>
                  <SessionProvider initial={initial}>{children}</SessionProvider>
                </LinkProvider>
              </LayerProvider>
            </Theme>
          )}
        </DisplayProvider>
      </I18nProvider>
    </MemoryRouter>
  )
}

/** Affiche l'application à une adresse, avec une session donnée (null = non connecté). */
export async function renderApp(path: string, opts: { user?: ClientUser | null, locale?: Locale, address?: string } = {}) {
  const assign = vi.spyOn(browser, 'assign').mockImplementation(() => {})
  const replace = vi.spyOn(browser, 'replace').mockImplementation(() => {})
  const r = render(<Providers path={path} locale={opts.locale} initial={session(opts.user === undefined ? user('viewer') : opts.user, opts.address ?? null)}><App /></Providers>)
  await settle()
  return { ...r, assign, replace }
}

/** Laisse passer les appels simulés et les mises à jour qui en découlent. */
export async function settle(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await act(async () => {
      await new Promise(r => setTimeout(r, 0))
    })
  }
}

export { screen }
