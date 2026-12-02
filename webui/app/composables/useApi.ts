// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Appels à l'API : en-tête CSRF, redirection vers la connexion sur 401,
// messages d'erreur traduits à partir du code renvoyé par le serveur.

import { rawFetch } from '~/utils/raw-fetch'
import { ERROR_HELP, docLink } from '~/utils/error-help'

interface FetchLikeError {
  statusCode?: number
  status?: number
  data?: { data?: { code?: string }, code?: string }
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export interface ApiOptions {
  method?: Method
  body?: BodyInit | Record<string, unknown> | null
  query?: Record<string, unknown>
  headers?: Record<string, string>
}

export function errorCode(err: unknown): string | undefined {
  const e = err as FetchLikeError
  return e?.data?.data?.code ?? e?.data?.code
}

export function errorStatus(err: unknown): number | undefined {
  const e = err as FetchLikeError
  return e?.statusCode ?? e?.status
}

/** Aide d'une erreur : cause probable, action, commande de diagnostic, liens. */
export interface ErrorHelp {
  key: string
  cause: string
  action: string
  command?: string
  doc?: string
  to?: string
}

export function useApi() {
  const session = useSession()
  const { t, te } = useI18n()

  async function api<T>(url: string, opts: ApiOptions = {}): Promise<T> {
    const method = opts.method ?? 'GET'
    const headers: Record<string, string> = { ...opts.headers }
    if (method !== 'GET' && session.state.value.csrf) headers['x-csrf-token'] = session.state.value.csrf
    try {
      const res: unknown = await rawFetch(url, { method, body: opts.body ?? undefined, query: opts.query, headers })
      return res as T
    }
    catch (err) {
      if (errorStatus(err) === 401 && url !== '/api/auth/login') {
        session.clear()
        await navigateTo('/login')
      }
      else if (errorCode(err) === 'E_PASSWORD_CHANGE_REQUIRED') {
        await navigateTo('/account')
      }
      throw err
    }
  }

  function errorMessage(err: unknown): string {
    const code = errorCode(err)
    if (code && te(`errors.${code}`)) return t(`errors.${code}`)
    if (errorStatus(err) === undefined) return t('errors.network')
    return t('errors.generic')
  }

  /**
   * Cause, action, commande de diagnostic et liens d'un code d'erreur (ou
   * d'une erreur de l'API) ; null quand aucun texte d'aide n'existe.
   */
  function errorHelp(errOrCode: unknown): ErrorHelp | null {
    const key = typeof errOrCode === 'string'
      ? errOrCode
      : errorCode(errOrCode) ?? (errorStatus(errOrCode) === undefined ? 'network' : 'generic')
    if (!te(`errorHelp.codes.${key}.cause`)) return null
    const ref = ERROR_HELP[key] ?? {}
    return {
      key,
      cause: t(`errorHelp.codes.${key}.cause`),
      action: t(`errorHelp.codes.${key}.action`),
      command: ref.command,
      doc: ref.doc ? docLink(ref.doc) : undefined,
      to: ref.to,
    }
  }

  /**
   * Notification d'erreur actionnable : le message, puis la cause et l'action,
   * avec un bouton vers l'aide (documentation ou page qui corrige).
   */
  function errorToast(err: unknown, title?: string) {
    const help = errorHelp(err)
    const link = help?.doc ?? help?.to
    return {
      title: title ?? errorMessage(err),
      color: 'error' as const,
      ...(help ? { description: `${help.cause} ${help.action}` } : {}),
      ...(link
        ? { actions: [{ label: t('errorHelp.help'), icon: 'i-lucide-life-buoy', color: 'neutral' as const, variant: 'outline' as const, onClick: () => void navigateTo(link) }] }
        : {}),
    }
  }

  return { api, errorMessage, errorHelp, errorToast }
}
