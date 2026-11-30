// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : codes d'erreur des fournisseurs d'identité. Un message ne
// porte jamais un mot de passe, un jeton, un code d'autorisation ni une
// réponse brute de l'annuaire : seulement un code stable, traduit par la
// console, et au plus un code système de la cause réseau.

export const IDP_ERROR_CODES = [
  'E_IDP_CONFIG', 'E_IDP_URL', 'E_IDP_BLOCKED', 'E_IDP_UNREACHABLE', 'E_IDP_TLS', 'E_IDP_TIMEOUT', 'E_IDP_TOO_LARGE',
  'E_IDP_BIND', 'E_IDP_USER_NOT_FOUND', 'E_IDP_AMBIGUOUS', 'E_IDP_BAD_PASSWORD', 'E_IDP_NO_SECRET',
  'E_IDP_DISCOVERY', 'E_IDP_RESPONSE', 'E_IDP_TOKEN', 'E_IDP_STATE', 'E_IDP_NONCE', 'E_IDP_DENIED', 'E_IDP_SUBJECT',
  'E_IDP_USERNAME', 'E_IDP_NO_ROLE', 'E_IDP_NO_URL', 'E_IDP_DISABLED', 'E_IDP_LINK_REQUIRED', 'E_IDP_INACTIVE', 'E_IDP_LOCKED',
  'E_IDP_MASS_DISAPPEARANCE',
] as const
export type IdpErrorCode = (typeof IDP_ERROR_CODES)[number]

export class IdpError extends Error {
  readonly code: IdpErrorCode
  /** Code système de la cause (ECONNREFUSED, CERT_HAS_EXPIRED…), jamais un texte libre. */
  readonly detail: string | null
  constructor(code: IdpErrorCode, detail: string | null = null) {
    super(detail ? `${code} (${detail})` : code)
    this.code = code
    this.detail = detail && /^[A-Z0-9_]{2,64}$/.test(detail) ? detail : null
    this.name = 'IdpError'
  }
}

const TLS_CODES = /^(CERT_|UNABLE_TO_|DEPTH_ZERO|SELF_SIGNED|ERR_TLS_|ERR_SSL_|HOSTNAME_MISMATCH|ERR_TLS_CERT_ALTNAME)/

/** Classe une erreur réseau (connexion, TLS, délai) sans en garder le texte. */
export function classifyNetworkError(err: unknown): IdpError {
  if (err instanceof IdpError) return err
  const e = err as { code?: unknown, name?: unknown }
  const code = typeof e?.code === 'string' ? e.code : null
  if (code === 'E_FORGE_RESOLVED_LOCAL' || code === 'E_IDP_BLOCKED') return new IdpError('E_IDP_BLOCKED')
  if (code && TLS_CODES.test(code)) return new IdpError('E_IDP_TLS', code)
  if (code === 'ETIMEDOUT' || e?.name === 'TimeoutError' || e?.name === 'AbortError') return new IdpError('E_IDP_TIMEOUT', code)
  return new IdpError('E_IDP_UNREACHABLE', code)
}
