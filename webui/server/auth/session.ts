// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Ouverture d'une session après une connexion réussie (locale, LDAP ou OIDC) :
// la session précédente du navigateur est révoquée, le cookie est httpOnly,
// Secure, SameSite=Strict (sessions et CSRF inchangés par la 1.0).

import { getHeader, setCookie, type H3Event } from 'h3'
import { getPool } from '../utils/db'
import { clientAddress } from '../utils/http'
import { getAuthSettings } from '../utils/settings'
import { SESSION_COOKIE, createSession, csrfTokenFor, revokeSession } from '../utils/sessions'

/** Ouvre la session (cookie httpOnly, Secure, SameSite=Strict) et rend le jeton CSRF. */
export async function openSession(event: H3Event, userId: number): Promise<string> {
  const pool = getPool()
  if (event.context.auth) await revokeSession(pool, event.context.auth.tokenHash)
  const { token, expiresAt } = await createSession(pool, userId, await getAuthSettings(pool), {
    ip: clientAddress(event) ?? null,
    userAgent: getHeader(event, 'user-agent') ?? null,
  })
  setCookie(event, SESSION_COOKIE, token, { httpOnly: true, secure: true, sameSite: 'strict', path: '/', expires: expiresAt })
  return csrfTokenFor(token)
}
