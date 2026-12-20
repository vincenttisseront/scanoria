// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Session côté navigateur (utilisateur, rôle, jeton CSRF ; jamais le cookie,
// httpOnly) et client API lié à la session : redirection vers la connexion sur
// 401, vers « Mon compte » quand le mot de passe doit changer. Même contrat que
// useSession.ts et useApi.ts côté Vue.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { hasRole, type Role } from '#shared/schemas'
import { apiFetch, errorCode, errorStatus, type ApiOptions } from './api'
import { useI18n } from './i18n'
import { goTo } from './link'

export interface ClientUser {
  id: number
  username: string
  display_name: string | null
  role: Role
  locale: 'fr' | 'en'
  must_change_password: boolean
}

export interface SessionState {
  loaded: boolean
  user: ClientUser | null
  csrf: string | null
  address: string | null
}

type SessionResponse
  = | { authenticated: false }
    | { authenticated: true, csrf: string, address: string | null, user: ClientUser }

const EMPTY: SessionState = { loaded: true, user: null, csrf: null, address: null }
/** Clé des recherches récentes de la palette (utils/palette.ts côté Vue). */
const RECENTS_KEY = 'scanoria.palette.recent'

interface Session {
  state: SessionState
  refresh: () => Promise<void>
  clear: () => void
  can: (role: Role) => boolean
  api: <T>(url: string, opts?: Omit<ApiOptions, 'csrf'>) => Promise<T>
  errorMessage: (err: unknown) => string
}

const Ctx = createContext<Session | null>(null)

export function SessionProvider({ children, initial }: { children: ReactNode, initial?: SessionState }) {
  const { t, te, locale, setLocale } = useI18n()
  const [state, setState] = useState<SessionState>(initial ?? { loaded: false, user: null, csrf: null, address: null })
  const csrf = useRef(state.csrf)
  csrf.current = state.csrf

  const refresh = useCallback(async () => {
    try {
      const res = await apiFetch<SessionResponse>('/api/auth/session')
      setState(res.authenticated ? { loaded: true, user: res.user, csrf: res.csrf, address: res.address } : EMPTY)
    }
    catch {
      setState(EMPTY)
    }
  }, [])

  const clear = useCallback(() => {
    setState(EMPTY)
    try {
      localStorage.removeItem(RECENTS_KEY)
    }
    catch {
      // stockage indisponible : sans conséquence
    }
  }, [])

  useEffect(() => {
    if (!state.loaded) void refresh()
  }, [state.loaded, refresh])

  const api = useCallback(async <T,>(url: string, opts: Omit<ApiOptions, 'csrf'> = {}): Promise<T> => {
    try {
      return await apiFetch<T>(url, { ...opts, csrf: csrf.current })
    }
    catch (err) {
      if (errorStatus(err) === 401 && url !== '/api/auth/login') {
        clear()
        // Retour à la page en cours après la connexion (consentement OAuth compris).
        const here = `${window.location.pathname}${window.location.search}`
        goTo(here !== '/' && !/^\/login(?:[/?]|$)/.test(here) ? `/login?next=${encodeURIComponent(here)}` : '/login')
      }
      else if (errorCode(err) === 'E_PASSWORD_CHANGE_REQUIRED') {
        goTo('/account')
      }
      throw err
    }
  }, [clear])

  // Langue : celle du compte au chargement, puis enregistrée à chaque changement.
  const applied = useRef(false)
  useEffect(() => {
    const u = state.user
    if (!u) return
    if (!applied.current) {
      applied.current = true
      if (u.locale !== locale) setLocale(u.locale)
      return
    }
    if (u.locale === locale) return
    api('/api/account', { method: 'PATCH', body: { locale } })
      .then(() => setState(s => (s.user ? { ...s, user: { ...s.user, locale } } : s)))
      .catch(() => { /* préférence non enregistrée : sans conséquence */ })
  }, [state.user, locale, setLocale, api])

  const value = useMemo<Session>(() => ({
    state,
    refresh,
    clear,
    can: role => !!state.user && hasRole(state.user.role, role),
    api,
    errorMessage: (err) => {
      const code = errorCode(err)
      if (code && te(`errors.${code}`)) return t(`errors.${code}`)
      if (errorStatus(err) === undefined) return t('errors.network')
      return t('errors.generic')
    },
  }), [state, refresh, clear, api, t, te])

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useSession(): Session {
  const v = useContext(Ctx)
  if (!v) throw new Error('useSession hors de SessionProvider')
  return v
}
