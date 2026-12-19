// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (docs/VEILLE.md, W10) : détection, sans IA, d'une release amont qui
// corrige probablement une faille. Mots-clés anglais (les notes de version
// des projets libres le sont presque toujours) et identifiants d'avis (CVE,
// GHSA). Seule une release ainsi détectée est gardée, affichée et, si le
// connecteur IA est actif, proposée à l'IA (décision D6 : texte public).

/** Mots-clés de sécurité : clé stable (affichage, i18n) et motif. */
export const SECURITY_KEYWORDS: readonly { key: string, re: RegExp }[] = [
  { key: 'advisory-id', re: /\b(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b/i },
  { key: 'security', re: /\bsecurity\b/i },
  { key: 'vulnerability', re: /\bvulnerab(?:le|ility|ilities)\b/i },
  { key: 'xss', re: /\b(?:xss|cross[- ]site scripting)\b/i },
  { key: 'csrf', re: /\b(?:csrf|cross[- ]site request forgery)\b/i },
  { key: 'ssrf', re: /\b(?:ssrf|server[- ]side request forgery)\b/i },
  { key: 'code-execution', re: /\b(?:rce|remote code execution|arbitrary code execution|code injection)\b/i },
  { key: 'injection', re: /\b(?:sql|command|shell|header|template|ldap|xpath|prompt) injection\b/i },
  { key: 'traversal', re: /\b(?:path|directory) traversal\b/i },
  { key: 'prototype-pollution', re: /\bprototype pollution\b/i },
  { key: 'denial-of-service', re: /\b(?:redos|denial[- ]of[- ]service)\b/i },
  { key: 'memory-safety', re: /\b(?:(?:buffer|heap|stack|integer) overflow|out[- ]of[- ]bounds (?:read|write)|use[- ]after[- ]free|double free)\b/i },
  { key: 'auth-bypass', re: /\b(?:auth(?:entication|orization)? bypass|privilege escalation)\b/i },
  { key: 'deserialization', re: /\b(?:unsafe|insecure|untrusted) deserializ/i },
  { key: 'open-redirect', re: /\bopen redirect\b/i },
  { key: 'disclosure', re: /\b(?:information (?:disclosure|leak)|sensitive data exposure|credential leak)\b/i },
  { key: 'smuggling', re: /\brequest smuggling\b/i },
  { key: 'xxe', re: /\b(?:xxe|xml external entit(?:y|ies))\b/i },
]
const ADVISORY_RE = /\b(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b/gi
export const MAX_ADVISORY_IDS = 50

/** Mots-clés trouvés (dans l'ordre de SECURITY_KEYWORDS) et identifiants d'avis cités, en majuscules (GHSA en minuscules après le préfixe). */
export function detectSecurity(title: string, text: string): { keywords: string[], advisory_ids: string[] } {
  const all = `${title}\n${text}`
  const keywords = SECURITY_KEYWORDS.filter(k => k.re.test(all)).map(k => k.key)
  const ids = new Set<string>()
  for (const m of all.matchAll(ADVISORY_RE)) {
    const id = m[0].toUpperCase().startsWith('GHSA') ? `GHSA${m[0].slice(4).toLowerCase()}` : m[0].toUpperCase()
    ids.add(id)
    if (ids.size >= MAX_ADVISORY_IDS) break
  }
  return { keywords, advisory_ids: [...ids] }
}

/** Dépôt amont « github.com/propriétaire/nom » (forme de package_signals.repo). */
export const UPSTREAM_REPO_RE = /^github\.com\/[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9._-]{1,100}$/
// eslint-disable-next-line no-control-regex
export const UPSTREAM_TAG_RE = /^[^\u0000- \u007f]{1,128}$/
/** Sujet de la tâche IA upstream-release : « github.com/o/n@tag » (le dépôt n'a jamais de « @ »). */
// eslint-disable-next-line no-control-regex
export const UPSTREAM_SUBJECT_RE = /^github\.com\/[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9._-]{1,100}@[^\u0000- \u007f]{1,128}$/

export function upstreamSubject(repo: string, tag: string): string | null {
  const s = `${repo}@${tag}`
  return UPSTREAM_REPO_RE.test(repo) && UPSTREAM_TAG_RE.test(tag) && UPSTREAM_SUBJECT_RE.test(s) ? s : null
}

export function parseUpstreamSubject(s: string): { repo: string, tag: string } | null {
  if (!UPSTREAM_SUBJECT_RE.test(s)) return null
  const at = s.indexOf('@')
  return { repo: s.slice(0, at), tag: s.slice(at + 1) }
}
