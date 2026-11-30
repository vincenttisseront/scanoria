// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : filtres LDAP sans injection (RFC 4515), sans base ni
// réseau (chargé seul par tests/b51-identite.sh).
// - toute valeur venue de l'utilisateur ou de l'annuaire est échappée octet
//   par octet : « * ( ) \ NUL » et tout octet hors ASCII imprimable deviennent
//   « \hh », ce qui interdit d'élargir ou de refermer le filtre ;
// - un gabarit d'administrateur ne contient que des jetons connus
//   ({username}, {dn}) et doit être un filtre parenthésé équilibré.

export const FILTER_TOKENS = ['{username}', '{dn}'] as const

/** Échappe une valeur d'assertion de filtre (RFC 4515 § 3). */
export function escapeFilterValue(value: string | Buffer): string {
  // Valeur binaire (objectGUID) : chaque octet est échappé.
  const binary = typeof value !== 'string'
  const bytes = binary ? value : Buffer.from(value, 'utf8')
  let out = ''
  for (const b of bytes) {
    const printable = !binary && b >= 0x20 && b < 0x7f
    if (!printable || b === 0x2a || b === 0x28 || b === 0x29 || b === 0x5c) out += `\\${b.toString(16).padStart(2, '0')}`
    else out += String.fromCodePoint(b)
  }
  return out
}

/** Parenthèses équilibrées, hors valeurs échappées ; aucun jeton inconnu. */
export function isValidFilterTemplate(template: string, required?: (typeof FILTER_TOKENS)[number]): boolean {
  if (!template || template.length > 1024 || !template.startsWith('(') || !template.endsWith(')')) return false
  if (/[\0\r\n]/.test(template)) return false
  const tokens = template.match(/\{[^}]*\}/g) ?? []
  if (tokens.some(t => !(FILTER_TOKENS as readonly string[]).includes(t))) return false
  if (required && !template.includes(required)) return false
  let depth = 0
  let i = 0
  while (i < template.length) {
    const c = template[i]
    if (c === '\\') {
      i += 3
      continue
    }
    if (c === '(') depth++
    else if (c === ')') {
      depth--
      if (depth < 0 || (depth === 0 && i !== template.length - 1)) return false
    }
    i++
  }
  return depth === 0
}

/** Remplit un gabarit : chaque jeton est remplacé par sa valeur échappée. */
export function buildFilter(template: string, values: { username?: string, dn?: string }): string {
  return template.replace(/\{(username|dn)\}/g, (_m, name: 'username' | 'dn') => {
    const v = values[name]
    if (v === undefined) throw new Error(`missing filter value: ${name}`)
    return escapeFilterValue(v)
  })
}
