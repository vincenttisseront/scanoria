// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : connexions OIDC en cours. `state`, `nonce` et
// vérificateur PKCE restent côté serveur, liés au navigateur par un cookie
// aléatoire (__Host-, httpOnly, Secure, SameSite=Lax : le retour du
// fournisseur est une navigation intersite). Une entrée sert une seule fois
// (un retour rejoué est refusé), expire au bout de 10 minutes, et leur nombre
// est borné. Un redémarrage de la console les oublie : il suffit de relancer
// la connexion.

import { randomBytes } from 'node:crypto'
import { safeEqual } from '../utils/sessions'

export const PENDING_COOKIE = '__Host-scanoria_oidc'
export const PENDING_TTL_MS = 10 * 60 * 1000
const MAX_PENDING = 1000

export interface PendingFlow {
  providerId: string
  state: string
  nonce: string
  verifier: string
  redirectUri: string
  /** « test » : essai par l'administrateur `testerId` (aucune session créée). */
  mode: 'login' | 'test'
  testerId: number | null
  next: string
  createdAt: number
}

const flows = new Map<string, PendingFlow>()

function purge(now: number): void {
  for (const [k, f] of flows) {
    if (now - f.createdAt >= PENDING_TTL_MS) flows.delete(k)
  }
  while (flows.size >= MAX_PENDING) {
    const oldest = flows.keys().next().value
    if (oldest === undefined) break
    flows.delete(oldest)
  }
}

/** Enregistre un parcours ; rend la valeur du cookie qui le désigne. */
export function savePending(flow: Omit<PendingFlow, 'createdAt'>, now = Date.now()): string {
  purge(now)
  const id = randomBytes(32).toString('base64url')
  flows.set(id, { ...flow, createdAt: now })
  return id
}

/**
 * Reprend et consomme le parcours du cookie si `state` correspond ; null
 * sinon (cookie absent, inconnu, expiré, déjà utilisé, ou `state` différent).
 */
export function takePending(cookie: string | undefined, state: string | undefined, now = Date.now()): PendingFlow | null {
  if (!cookie || !/^[A-Za-z0-9_-]{43}$/.test(cookie)) return null
  const flow = flows.get(cookie)
  if (!flow) return null
  flows.delete(cookie)
  if (now - flow.createdAt >= PENDING_TTL_MS) return null
  if (typeof state !== 'string' || !safeEqual(state, flow.state)) return null
  return flow
}

/** Tests seulement. */
export function clearPending(): void {
  flows.clear()
}

export function pendingCount(): number {
  return flows.size
}

/** Chemin de retour sûr dans la console (jamais une autre origine). */
export function safeNext(raw: unknown): string {
  return typeof raw === 'string' && /^\/(?![/\\])[A-Za-z0-9/_.~%=&?-]{0,400}$/.test(raw) && !raw.startsWith('/api/') ? raw : '/'
}
