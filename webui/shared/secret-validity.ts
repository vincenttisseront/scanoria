// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.3 (Q6) : ce que la forme d'un secret apprend de sa validité, relevé hors
// ligne par le module secret-check. Une date est comparée au jour où on la lit.
// Rien n'est « sans risque » faute de réponse : sans conclusion, « unknown ».

export const VALIDITY_STATES = ['expires', 'certificate', 'no-expiry', 'encrypted', 'checksum-ok', 'checksum-bad', 'example', 'test', 'public'] as const
/** États datés : « certificate » porte la fin du certificat d'une clé privée, la clé elle-même n'expire pas. */
export const DATED_STATES: readonly string[] = ['expires', 'certificate']
export interface SecretValidity { state: (typeof VALIDITY_STATES)[number], expires_at: string | null }

export const VALIDITY_KINDS = ['expired', 'expires', 'cert-expired', 'cert-expires', 'no-expiry', 'encrypted', 'checksum-ok', 'checksum-bad', 'example', 'test', 'public', 'unknown'] as const
export type ValidityKind = (typeof VALIDITY_KINDS)[number]

/** Filtre de la liste : utilisable selon sa forme, écarté par sa forme, sans conclusion. */
export const VALIDITY_GROUPS = ['usable', 'unusable', 'unknown'] as const
export type ValidityGroup = (typeof VALIDITY_GROUPS)[number]

export function validityKind(v: SecretValidity | null | undefined, now = new Date()): ValidityKind {
  if (!v) return 'unknown'
  if (v.state !== 'expires' && v.state !== 'certificate') return v.state
  const end = v.expires_at ? Date.parse(v.expires_at) : Number.NaN
  if (Number.isNaN(end)) return 'unknown'
  const ended = end <= now.getTime()
  if (v.state === 'certificate') return ended ? 'cert-expired' : 'cert-expires'
  return ended ? 'expired' : 'expires'
}

export const UNUSABLE_KINDS: readonly ValidityKind[] = ['expired', 'checksum-bad', 'example', 'test', 'public']
export const USABLE_KINDS: readonly ValidityKind[] = ['expires', 'cert-expires', 'no-expiry', 'checksum-ok']
