// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H9 (0.9, chantier B) : équivalent Jira de sanitizeForForge (contrat 30).
// Les tickets sont rendus en Markdown restreint (render.ts) ; ce module les
// convertit en balisage wiki de Jira (API REST v2) en neutralisant tout ce
// que Jira interpréterait :
// - mentions « [~compte] », images « !…! », macros « {…} », tableaux « | »,
//   listes et titres hors de ceux que l'appliance produit ;
// - liens : seulement vers la console et les références CWE, CVE et OSV
//   (allowedLink) ; toute autre URL est rendue inerte (« hxxps:// », « [.] ») ;
// - blocs de code en {noformat} (aucun balisage interprété), sans qu'un
//   « {noformat} » du texte puisse les refermer ;
// - caractères de contrôle et bidirectionnels retirés, texte borné.
// Aucune dépendance hors de forges/sanitize.ts : chargé seul par
// tests/b42-tickets.sh.

import { allowedLink } from '../forges/sanitize'

export const MAX_JIRA_TEXT = 30_000

/** Caractères qui ont un sens dans le balisage wiki de Jira : toujours échappés. */
const SPECIAL = new Set(['\\', '{', '}', '[', ']', '!', '|', '~', '^', '*', '_', '+', '-', '?', '#'])

// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g

function lit(text: string): string {
  let out = ''
  for (const c of text) out += SPECIAL.has(c) ? `\\${c}` : c
  return out
}

/** URL rendue inerte : schéma altéré et points entre crochets (échappés ensuite). */
function defang(url: string): string {
  return url
    .replace(/^https?:/i, m => (m.toLowerCase() === 'https:' ? 'hxxps:' : 'hxxp:'))
    .replace(/^(ftp|ftps|file|javascript|data|mailto|vbscript):/i, (_m, p: string) => `${p.toLowerCase()}[:]`)
    .replace(/\./g, '[.]')
}

/** Échappements Markdown (escapeInline) : le caractère seul, rendu littéral pour Jira. */
const TOKEN_RE = /\\([\\`*_{}[\]()#+\-!|~@:.>])|`([^`\n]{1,500})`|\*\*([^*\n]{1,500})\*\*|\[([^\]\n]{1,300})\]\(\s*([^()\s]{1,2000})\s*\)|((?:https?|ftps?|file|javascript|data|mailto|vbscript):[^\s<>()]*)/gi

/** Lien permis, et sans caractère qui fermerait le lien Jira. */
function linkable(url: string, consoleUrl: string | null): boolean {
  return !/[[\]|{}\s]/.test(url) && allowedLink(url, consoleUrl)
}

function inline(text: string, consoleUrl: string | null): string {
  let out = ''
  let last = 0
  for (const m of text.matchAll(TOKEN_RE)) {
    out += lit(text.slice(last, m.index))
    last = m.index + m[0].length
    const [, escaped, code, bold, label, url, bare] = m
    if (escaped !== undefined) out += lit(escaped)
    else if (code !== undefined) out += `{{${lit(code)}}}`
    else if (bold !== undefined) out += `*${lit(bold)}*`
    else if (label !== undefined && url !== undefined) out += linkable(url, consoleUrl) ? `[${lit(label)}|${url}]` : `${lit(label)} (${lit(defang(url))})`
    else if (bare !== undefined) out += linkable(bare, consoleUrl) ? `[${bare}]` : lit(defang(bare))
  }
  return out + lit(text.slice(last))
}

const FENCE_RE = /^ {0,3}(`{3,}|~{3,})/

/**
 * Markdown restreint → balisage wiki Jira neutralisé. Titres « ## » et
 * listes « - » de premier niveau sont gardés, tout le reste est littéral.
 */
export function jiraFromMarkdown(markdown: string, opts: { consoleUrl?: string | null, maxLength?: number } = {}): string {
  const consoleUrl = opts.consoleUrl ?? null
  const max = Math.min(opts.maxLength ?? MAX_JIRA_TEXT, MAX_JIRA_TEXT)
  const lines = (typeof markdown === 'string' ? markdown : '').replace(/\r\n?/g, '\n').replace(CONTROL_RE, '').split('\n')
  const out: string[] = []
  let fence: string | null = null
  for (const line of lines) {
    const f = FENCE_RE.exec(line)
    if (fence) {
      if (f && f[1]![0] === fence[0] && f[1]!.length >= fence.length && line.trim() === f[1]) {
        fence = null
        out.push('{noformat}')
      }
      else {
        // Un « {noformat} » du contenu ne referme jamais le bloc.
        out.push(line.replace(/\{noformat\}/gi, '{ noformat }'))
      }
      continue
    }
    if (f) {
      fence = f[1]!
      out.push('{noformat}')
      continue
    }
    // Un seul blanc consommé par l'expression (aucun retour arrière) ; le reste est rogné.
    const heading = /^(#{1,6})\s(.*)$/.exec(line)
    const item = /^ {0,3}[-*]\s(.*)$/.exec(line)
    if (heading) out.push(`h${Math.min(6, heading[1]!.length + 1)}. ${inline(heading[2]!.trimStart(), consoleUrl)}`)
    else if (item) out.push(`* ${inline(item[1]!.trimStart(), consoleUrl)}`)
    else out.push(inline(line, consoleUrl))
  }
  if (fence) out.push('{noformat}')
  let text = out.join('\n')
  if (text.length > max) {
    const note = '\n\n… (texte tronqué / text truncated)'
    text = text.slice(0, max - note.length)
    // Un bloc coupé est refermé ; un échappement coupé en fin de texte est retiré.
    if ((text.match(/^\{noformat\}$/gm) ?? []).length % 2 === 1) text += '\n{noformat}'
    else text = text.replace(/\\$/, '')
    text += note
  }
  return text
}
