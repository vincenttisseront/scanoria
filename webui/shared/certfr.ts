// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.3 (W5) : références du CERT-FR (avis « AVI », alertes « ALE ») et lien
// vers leur page publique. Une référence n'est jamais un alias de
// regroupement : un avis couvre souvent des dizaines de CVE.

export const CERTFR_REF_RE = /^CERTFR-20\d{2}-(AVI|ALE)-\d{1,5}$/

/** Page publique d'un avis ou d'une alerte, ou null pour une référence invalide. */
export function certfrUrl(ref: string): string | null {
  const m = CERTFR_REF_RE.exec(ref)
  if (!m) return null
  return `https://cert.cyber.gouv.fr/${m[1] === 'ALE' ? 'alerte' : 'avis'}/${ref}/`
}
