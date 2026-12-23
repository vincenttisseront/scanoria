// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Appels à l'API depuis l'application React : même contrat que useApi.ts côté
// Vue (jeton CSRF sur les écritures, erreurs portant le code du serveur).

export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export interface ApiOptions {
  method?: Method
  body?: unknown
  query?: Record<string, string | number | boolean | null | undefined>
  csrf?: string | null
  signal?: AbortSignal
}

/** Erreur d'un appel : statut HTTP (absent = réseau) et code applicatif. */
export class ApiError extends Error {
  constructor(public status: number | undefined, public code: string | undefined, message: string, public reason?: string) {
    super(message)
    this.name = 'ApiError'
  }
}

function withQuery(url: string, query?: ApiOptions['query']): string {
  if (!query) return url
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== null && v !== '') params.set(k, String(v))
  const qs = params.toString()
  return qs ? `${url}${url.includes('?') ? '&' : '?'}${qs}` : url
}

export async function apiFetch<T>(url: string, opts: ApiOptions = {}): Promise<T> {
  const method = opts.method ?? 'GET'
  const headers: Record<string, string> = { accept: 'application/json' }
  let body: BodyInit | undefined
  if (opts.body !== undefined && opts.body !== null) {
    if (opts.body instanceof FormData || opts.body instanceof Blob) body = opts.body
    else {
      headers['content-type'] = 'application/json'
      body = JSON.stringify(opts.body)
    }
  }
  if (method !== 'GET' && opts.csrf) headers['x-csrf-token'] = opts.csrf
  let res: Response
  try {
    res = await fetch(withQuery(url, opts.query), { method, headers, body, credentials: 'same-origin', signal: opts.signal })
  }
  catch (err) {
    if ((err as Error)?.name === 'AbortError') throw err
    throw new ApiError(undefined, undefined, 'network')
  }
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    }
    catch {
      data = text
    }
  }
  if (!res.ok) {
    const d = data as { data?: { code?: string, reason?: string }, code?: string } | null
    throw new ApiError(res.status, d?.data?.code ?? d?.code, res.statusText || String(res.status), d?.data?.reason)
  }
  return data as T
}

export function errorCode(err: unknown): string | undefined {
  return err instanceof ApiError ? err.code : undefined
}

export function errorStatus(err: unknown): number | undefined {
  return err instanceof ApiError ? err.status : undefined
}
