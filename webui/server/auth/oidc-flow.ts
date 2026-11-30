// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : parcours OIDC complet côté console.
// - start : fournisseur actif (ou désactivé en essai par un administrateur),
//   URL d'autorisation, cookie du parcours (SameSite=Lax, 10 minutes) ;
// - callback : parcours repris une seule fois (state comparé à temps
//   constant), code échangé, jeton vérifié, puis
//     • connexion : rôle relu, compte provisionné ou retrouvé, session ;
//     • essai : rôle obtenu enregistré, aucune session ouverte.
// La page de retour ne reçoit qu'un code générique (?sso=denied|error) : la
// raison détaillée est dans l'audit. Aucune valeur du fournisseur n'est
// reflétée telle quelle dans la réponse.

import { deleteCookie, getCookie, getQuery, setCookie, type H3Event } from 'h3'
import { consoleUrl } from '../forges/context'
import { getPool } from '../utils/db'
import { clientAddress } from '../utils/http'
import { getAuthSettings } from '../utils/settings'
import { IdpError } from './errors'
import { traceLogin, traceTest } from './login'
import { PENDING_COOKIE, PENDING_TTL_MS, safeNext, savePending, takePending } from './pending'
import { oidcProvider } from './providers'
import { signInExternal } from './provision'
import { resolveRole } from './roles'
import { openSession } from './session'
import { getProvider, providerSecret, type ProviderRow } from './store'

export const CALLBACK_PATH = '/api/auth/oidc/callback'

/** URI de redirection à déclarer chez le fournisseur, ou null tant que l'appliance n'a pas de nom. */
export async function redirectUri(): Promise<string | null> {
  const base = await consoleUrl()
  return base ? `${base}${CALLBACK_PATH}` : null
}

/** Démarre un parcours ; rend l'URL du fournisseur vers laquelle renvoyer le navigateur. */
export async function startOidc(event: H3Event, provider: ProviderRow, opts: { mode: 'login' | 'test', testerId?: number, next?: unknown }): Promise<string> {
  if (provider.kind !== 'oidc') throw new IdpError('E_IDP_CONFIG')
  if (opts.mode === 'login' && !provider.enabled) throw new IdpError('E_IDP_DISABLED')
  const uri = await redirectUri()
  if (!uri) throw new IdpError('E_IDP_NO_URL')
  const begin = await oidcProvider.begin!(oidcProvider.parse(provider.config), uri)
  const id = savePending({
    providerId: provider.id, state: begin.state, nonce: begin.nonce, verifier: begin.verifier, redirectUri: uri,
    mode: opts.mode, testerId: opts.testerId ?? null, next: safeNext(opts.next),
  })
  setCookie(event, PENDING_COOKIE, id, { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: PENDING_TTL_MS / 1000 })
  return begin.url
}

function codeOf(err: unknown): string {
  return err instanceof IdpError ? err.code : 'E_IDP_RESPONSE'
}

function detailOf(err: unknown): string | null {
  return err instanceof IdpError ? err.detail : null
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length <= 4096 ? v : undefined)

/** Termine le parcours ; rend le chemin de la console vers lequel rediriger. */
export async function finishOidc(event: H3Event): Promise<string> {
  const pool = getPool()
  const ip = clientAddress(event) ?? null
  const q = getQuery(event)
  const cookie = getCookie(event, PENDING_COOKIE)
  deleteCookie(event, PENDING_COOKIE, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' })
  const settings = await getAuthSettings(pool)
  const flow = takePending(cookie, str(q.state))
  if (!flow) {
    await traceLogin(pool, { outcome: 'failure', method: 'oidc', username: '-', reason: 'state', ip }, settings)
    return '/login?sso=error'
  }
  const provider = await getProvider(pool, flow.providerId)
  const fail = async (reason: string, detail: string | null = null): Promise<string> => {
    if (flow.mode === 'test' && provider && flow.testerId) {
      const tester = await testerOf(flow.testerId)
      if (tester) await traceTest(pool, { provider, actor: { ...tester, ip }, error: reason })
      return `/system/identity?tested=${provider.id}&result=${encodeURIComponent(reason)}`
    }
    await traceLogin(pool, { outcome: 'failure', method: 'oidc', provider, username: '-', reason: detail ? `${reason}:${detail}` : reason, ip }, settings)
    return '/login?sso=error'
  }
  if (!provider || provider.kind !== 'oidc' || (flow.mode === 'login' && !provider.enabled)) return fail('E_IDP_DISABLED')
  if (q.error !== undefined) return fail('E_IDP_DENIED')
  const code = str(q.code)
  if (!code) return fail('E_IDP_STATE')
  let identity
  try {
    identity = await oidcProvider.complete!(oidcProvider.parse(provider.config), { secret: await providerSecret(pool, provider) }, {
      code, state: flow.state, nonce: flow.nonce, verifier: flow.verifier, redirectUri: flow.redirectUri,
    })
  }
  catch (err) {
    return fail(codeOf(err), detailOf(err))
  }
  if (flow.mode === 'test') {
    const tester = flow.testerId ? await testerOf(flow.testerId) : null
    if (!tester) return '/login?sso=error'
    const role = resolveRole(identity.groups, provider.group_roles)
    await traceTest(pool, { provider, actor: { ...tester, ip }, error: role ? null : 'E_IDP_NO_ROLE', role, external: identity.username })
    return `/system/identity?tested=${provider.id}&result=${role ? 'ok' : 'E_IDP_NO_ROLE'}`
  }
  const outcome = await signInExternal(pool, provider, identity)
  if (!outcome.ok) {
    await traceLogin(pool, {
      outcome: 'failure', method: 'oidc', provider, username: outcome.username ?? identity.username.slice(0, 64),
      userId: outcome.userId ?? null, reason: outcome.reason, subject: identity.subject, ip,
    }, settings)
    return '/login?sso=denied'
  }
  await openSession(event, outcome.userId)
  await traceLogin(pool, { outcome: 'success', method: 'oidc', provider, username: outcome.username, userId: outcome.userId, created: outcome.created, ip }, settings)
  // La page de connexion relit la session (le cookie SameSite=Strict n'accompagne
  // pas la suite d'une navigation venue du fournisseur) puis va à `next`.
  return `/login?sso=ok&next=${encodeURIComponent(flow.next)}`
}

/** Administrateur actif qui a lancé l'essai (le rôle peut avoir changé depuis). */
async function testerOf(userId: number): Promise<{ userId: number, username: string } | null> {
  const { rows } = await getPool().query<{ username: string }>(
    `SELECT username FROM users WHERE id = $1 AND is_active AND role = 'admin'`, [userId])
  return rows[0] ? { userId, username: rows[0].username } : null
}
