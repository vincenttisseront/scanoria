// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.5 (Q7) : fonctions de protection d'un projet. Une fonction (langue, type de
// faille) validée par un administrateur est ajoutée aux règles de suivi des données
// de l'appliance : un résultat qui passe par elle quitte « À corriger », jamais le verdict.

export const SANITIZER_LANGUAGES = ['javascript', 'python', 'java', 'go', 'php'] as const
export type SanitizerLanguage = (typeof SANITIZER_LANGUAGES)[number]

/** Types de faille suivis par langue : exactement ceux des règles de teinte livrées (testé). */
export const SANITIZER_CWES: Record<SanitizerLanguage, readonly string[]> = {
  javascript: ['CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-95', 'CWE-601', 'CWE-918'],
  python: ['CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-95', 'CWE-502', 'CWE-601', 'CWE-918'],
  java: ['CWE-22', 'CWE-78', 'CWE-89', 'CWE-502', 'CWE-601', 'CWE-918'],
  go: ['CWE-22', 'CWE-78', 'CWE-89', 'CWE-601', 'CWE-918'],
  php: ['CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-95', 'CWE-98', 'CWE-502'],
}
export const ALL_SANITIZER_CWES = ['CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-95', 'CWE-98', 'CWE-502', 'CWE-601', 'CWE-918'] as const

/** Nom simple ou qualifié (« nettoie », « utils.nettoie », « Outils::nettoie » en PHP). */
export const FUNCTION_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,99}(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]{0,99}){0,3}$/

/** Mots réservés des cinq langues : même liste que KEYWORDS de sast_run.py (testé). */
export const FUNCTION_KEYWORDS: ReadonlySet<string> = new Set(`and array as assert async await break case catch class clone const continue def default defer
del delete do echo elif else empty enum eval except exec exit export extends finally fn for foreach from func function
global go goto if implements import in include instanceof interface is isset lambda list match new nonlocal not or package
pass print raise range require return select self static struct super switch synchronized this throw try type typeof
unset use var void while with xor yield`.split(/\s+/))

export function isSanitizerName(language: SanitizerLanguage, name: string): boolean {
  return FUNCTION_NAME_RE.test(name)
    && !name.includes(language === 'php' ? '.' : '::')
    && !name.toLowerCase().split(/\.|::/).some(p => FUNCTION_KEYWORDS.has(p))
}

export const SANITIZER_STATUSES = ['requested', 'approved', 'refused', 'revoked'] as const
export type SanitizerStatus = (typeof SANITIZER_STATUSES)[number]
