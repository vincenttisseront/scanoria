// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.0 (M5) : ce qu'un appel MCP peut voir, et comment les données sortent.
// - Projets visibles : actifs, jamais « aucun envoi à l'IA » (Claude est une
//   IA et ses réponses partent chez Anthropic), et seulement ceux du jeton
//   quand il est restreint. Un objet d'un autre projet répond « introuvable »,
//   sans rien révéler.
// - Les textes issus du code analysé (message, extrait, titre, motif) sont des
//   données hostiles : tout ce qui ressemble à un secret est remplacé par sa
//   forme (même masquage que pour l'IA, § 3.5), les caractères de contrôle,
//   directionnels et invisibles sont retirés, la longueur est bornée.

import type { Queryable } from '../utils/db'
import { redactText } from '../ai/redact'
import { maskLog } from '../health/log'
import type { McpCaller } from './tokens'

export class McpToolError extends Error {
  constructor(public readonly code: string, message?: string) {
    super(message ?? code)
  }
}

export const NOT_FOUND = () => new McpToolError('E_NOT_FOUND', 'not found or not visible through MCP')

/** Identifiants des projets que l'appelant voit par MCP. */
export async function visibleProjectIds(db: Queryable, caller: McpCaller): Promise<Set<string>> {
  const res = await db.query<{ id: string }>(
    `SELECT id::text FROM projects
      WHERE archived_at IS NULL AND NOT ai_opt_out
        AND ($1::uuid[] IS NULL OR id = ANY($1::uuid[]))`,
    [caller.projectIds],
  )
  return new Set(res.rows.map(r => r.id))
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Projet désigné par son identifiant ou son slug, s'il est visible. */
export async function resolveProject(db: Queryable, caller: McpCaller, ref: string): Promise<string> {
  const key = ref.trim()
  const res = await db.query<{ id: string }>(
    UUID_RE.test(key) ? 'SELECT id::text FROM projects WHERE id = $1' : 'SELECT id::text FROM projects WHERE slug = $1',
    [UUID_RE.test(key) ? key.toLowerCase() : key],
  )
  const id = res.rows[0]?.id
  if (!id || !(await visibleProjectIds(db, caller)).has(id)) throw NOT_FOUND()
  return id
}

/** Vérifie qu'un objet rattaché à un projet est visible ; sinon « introuvable ». */
export async function assertVisible(db: Queryable, caller: McpCaller, projectId: string | null | undefined): Promise<void> {
  if (!projectId || !(await visibleProjectIds(db, caller)).has(projectId)) throw NOT_FOUND()
}

// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu
const HOSTILE_KEYS = new Set(['message', 'snippet', 'title', 'status_reason', 'reason', 'description', 'help', 'rule_name'])
/** Sous-arbres entièrement issus du code analysé ou d'une sortie IA : toutes leurs chaînes passent par hostileText. */
const HOSTILE_SUBTREES = new Set(['output', 'error', 'entry', 'target', 'chain', 'signal', 'evidence', 'steps'])
export const MAX_TEXT = 4000

/** Texte issu du code analysé : secrets masqués, caractères piégés retirés, longueur bornée. */
export function hostileText(input: string, max = MAX_TEXT): string {
  let s = input.normalize('NFC').replace(/\r\n?/g, '\n').replace(CONTROL_RE, '')
  s = redactText(s).text
  if (s.length > max) s = `${s.slice(0, max - 1)}…`
  return s
}

/** Texte long déjà neutralisé (journal, correctif) : sanitizeOutput le rend tel quel, sans la borne MAX_TEXT. */
class CleanText {
  constructor(readonly value: string) {}
}

/** Texte hostile de plus de MAX_TEXT, neutralisé puis borné à `max`. */
export function cleanText(input: string, max: number): CleanText {
  return new CleanText(hostileText(input, max))
}

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\u001B(?:\[[0-9;?]{0,32}[ -/]{0,8}[@-~]|\][^\u0007\u001B]{0,256}(?:\u0007|\u001B\\))/g

/**
 * Journal d'un module : séquences de terminal et caractères piégés retirés,
 * puis masqué de nouveau (un caractère invisible ne doit pas couper un secret
 * devant le masquage). Garde la fin, là où se trouve l'erreur.
 */
export function cleanLog(input: string, max: number): { text: CleanText, cut: boolean } {
  const bare = input.replace(ANSI_RE, '').replace(/\r\n?/g, '\n').replace(CONTROL_RE, '')
  const masked = maskLog(bare, { aggressive: true })
  const cut = masked.length > max
  return { text: new CleanText(cut ? `…${masked.slice(masked.length - max + 1)}` : masked), cut }
}

/**
 * Parcourt une réponse : les champs de texte libre (HOSTILE_KEYS) passent par
 * hostileText ; toutes les autres chaînes perdent leurs caractères piégés et
 * sont bornées (identifiants, chemins, empreintes restent lisibles).
 */
export function sanitizeOutput<T>(value: T): T {
  const walk = (v: unknown, key: string | null, depth: number, hostile = false): unknown => {
    if (depth > 12) return null
    if (v instanceof CleanText) return v.value
    if (typeof v === 'string') {
      if (hostile || (key && HOSTILE_KEYS.has(key))) return hostileText(v)
      const s = v.replace(CONTROL_RE, '')
      return s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT - 1)}…` : s
    }
    if (Array.isArray(v)) return v.slice(0, 500).map(x => walk(x, key, depth + 1, hostile))
    if (v && typeof v === 'object') {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>)
        .map(([k, x]) => [k, walk(x, k, depth + 1, hostile || HOSTILE_SUBTREES.has(k))]))
    }
    return v
  }
  return walk(value, null, 0) as T
}
