// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.10 (Q3) : le défaut qu'une personne a confirmé existe-t-il ailleurs ?
// Comparaison locale et déterministe, sans IA : forme du code de l'extrait,
// règle, faille et fonction appelée. Entre projets, seules des métadonnées
// sont montrées (projet, chemin, règle, gravité), jamais le code. Une variante
// n'est qu'une proposition : son statut ne change que par une personne.

import { VARIANT_CATEGORIES, type Variant, type VariantDetail, type VariantKind, type VariantOrigin, type VariantRule, type VariantSummary } from '#shared/variants'
import type { Queryable } from '../utils/db'
import { EFFECTIVE_STATUS } from './triage'

const MAX_ORIGINS = 200
const MAX_CANDIDATES = 10_000
const MAX_SNIPPET = 400
export const MAX_VARIANTS = 200

/** Faiblesses trop larges pour rapprocher deux résultats. */
const BROAD_CWE = new Set(['CWE-20', 'CWE-200', 'CWE-284', 'CWE-398', 'CWE-691', 'CWE-693', 'CWE-707', 'CWE-710', 'CWE-1035', 'CWE-1104'])
const KEYWORDS = new Set(['if', 'else', 'for', 'while', 'return', 'new', 'await', 'async', 'function', 'def', 'fn', 'func', 'try', 'catch', 'except', 'with', 'in', 'not', 'and', 'or', 'null', 'None', 'nil', 'true', 'false', 'True', 'False', 'self', 'this', 'var', 'let', 'const', 'import', 'from', 'switch', 'case', 'throw', 'raise', 'lambda', 'yield', 'typeof', 'instanceof', 'print'])
// Une chaîne non fermée va jusqu'à la fin de sa ligne : chaque lecture aboutit, sans retour en arrière.
const TOKEN_RE = /(?<str>[furbFURB]{0,2}(?:"(?:\\.|[^"\\\n])*(?:"|\\)?|'(?:\\.|[^'\\\n])*(?:'|\\)?|`(?:\\.|[^`\\])*(?:`|\\)?))|(?<num>\b\d[\w.]*)|(?<id>[A-Za-z_$][\w$]*)|(?<op>->|=>|::|[^\s\w])/g
const COMMENT_RE = /\/\*[\s\S]*?(?:\*\/|$)|(?:^|\s)\/\/[^\n]*/g
const HASH_COMMENT_RE = /(?:^|\s)#[^\n]*/g
/** Langages où « # » commence un commentaire ; ailleurs c'est du code (Rust, C, JavaScript). */
const HASH_LANGUAGES = new Set(['py', 'rb', 'sh', 'php', 'yaml', 'tf', 'pl', 'docker', 'r', 'ex', 'toml'])

export interface CodeShape { shape: string | null, calls: string[] }

/**
 * Forme d'un extrait : chaînes, nombres et noms de variables effacés, appels,
 * attributs et mots du langage gardés. null si rien n'y est appelé : deux
 * affectations quelconques auraient la même forme.
 */
export function codeShape(snippet: string | null, language = ''): CodeShape {
  if (!snippet) return { shape: null, calls: [] }
  const hash = HASH_LANGUAGES.has(language)
  let code = snippet.slice(0, MAX_SNIPPET)
  if (!hash || language === 'php') code = code.replace(COMMENT_RE, ' ')
  if (hash) code = code.replace(HASH_COMMENT_RE, ' ')
  const tokens = [...code.matchAll(TOKEN_RE)]
  const out: string[] = []
  const calls = new Set<string>()
  tokens.forEach((m, i) => {
    const g = m.groups!
    if (g.str) out.push('S')
    else if (g.num) out.push('N')
    else if (g.id) {
      const before = tokens[i - 1]?.[0]
      const called = tokens[i + 1]?.[0] === '('
      if (called && !KEYWORDS.has(g.id) && g.id.length > 2) calls.add(g.id)
      out.push(KEYWORDS.has(g.id) || called || before === '.' || before === '::' || before === '->' ? g.id : 'v')
    }
    else out.push(m[0])
  })
  return { shape: calls.size && out.length >= 4 ? out.join(' ') : null, calls: [...calls] }
}

const EXTENSIONS: Record<string, string> = { mjs: 'js', cjs: 'js', jsx: 'js', ts: 'js', tsx: 'js', mts: 'js', cts: 'js', vue: 'js', yml: 'yaml', bash: 'sh', htm: 'html', phtml: 'php', tfvars: 'tf', kts: 'kt', cc: 'cpp', hpp: 'cpp', h: 'cpp', c: 'cpp' }
function languageOf(path: string | null): string {
  if (/(?:^|\/)(?:Dockerfile|Containerfile)[^/]*$|\.dockerfile$/i.test(path ?? '')) return 'docker'
  const ext = /\.([a-z0-9]{1,8})$/i.exec(path ?? '')?.[1]?.toLowerCase() ?? ''
  return EXTENSIONS[ext] ?? ext
}

interface Row {
  id: string
  project_id: string
  project_name: string
  tool: string
  rule_id: string
  title: string
  severity: string
  path: string | null
  start_line: number | null
  cwe: string[]
  correlation_key: string | null
  snippet: string | null
  status: string
}
interface OriginRow extends Row { confirmed_at: string | null, confirmed_by: string | null }
interface Indexed extends Row { language: string, code: () => CodeShape }

/** La forme n'est calculée que pour les résultats vraiment comparés, une seule fois. */
function index<T extends Row>(r: T): T & Indexed {
  const language = languageOf(r.path)
  let shape: CodeShape | null = null
  return { ...r, language, code: () => (shape ??= codeShape(r.snippet, language)) }
}

const COLUMNS = `f.id, f.project_id, p.name AS project_name, f.tool, f.rule_id, f.title, f.severity, f.path, f.start_line, f.cwe, f.correlation_key,
  left(f.snippet, ${MAX_SNIPPET}) AS snippet, ${EFFECTIVE_STATUS} AS status`
const ELIGIBLE = `p.archived_at IS NULL AND f.secret_type IS NULL AND f.package IS NULL AND f.category = ANY($1::text[])`

/** Le résultat trouvé par un autre outil au même endroit est le même défaut, pas une variante. */
function sameDefect(a: Row, b: Row): boolean {
  if (a.id === b.id) return true
  if (a.project_id !== b.project_id) return false
  return (a.path === b.path && a.start_line === b.start_line) || (a.correlation_key !== null && a.correlation_key === b.correlation_key)
}

type OwnRule = Pick<RuleRow, 'rule_id' | 'engine'>
const ownRule = (rules: OwnRule[], c: Row) => rules.some(r => c.tool === r.engine && c.rule_id === r.rule_id)

function variantKind(o: Indexed, c: Indexed, rules: OwnRule[]): VariantKind | null {
  if (sameDefect(o, c)) return null
  if (ownRule(rules, c)) return 'custom'
  const cwe = o.cwe.some(x => c.cwe.includes(x) && !BROAD_CWE.has(x))
  const rule = o.tool === c.tool && o.rule_id === c.rule_id
  if (o.language !== c.language) return null
  if (!rule && !cwe) return null
  const a = o.code()
  const b = c.code()
  // Une même forme ne suffit pas : la règle ou la faille est déjà la même ici.
  if (a.shape !== null && a.shape === b.shape) return 'pattern'
  if (rule) return 'rule'
  return a.calls.some(x => b.calls.includes(x)) ? 'weakness' : null
}

async function origins(db: Queryable, filter: { projectId?: string | null, id?: string }): Promise<(OriginRow & Indexed)[]> {
  const { rows } = await db.query<OriginRow>(
    `SELECT ${COLUMNS}, to_char(f.status_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS confirmed_at, u.username AS confirmed_by
       FROM findings f JOIN projects p ON p.id = f.project_id LEFT JOIN users u ON u.id = f.status_by
      WHERE ${ELIGIBLE} AND f.status = 'confirmed' AND ($2::uuid IS NULL OR f.project_id = $2) AND ($3::uuid IS NULL OR f.id = $3)
      ORDER BY f.status_at DESC NULLS LAST, f.id LIMIT $4`, [[...VARIANT_CATEGORIES], filter.projectId ?? null, filter.id ?? null, MAX_ORIGINS])
  return rows.map(index)
}

interface RuleRow extends VariantRule { finding_id: string, engine: string }

async function rulesOf(db: Queryable, ids: string[]): Promise<RuleRow[]> {
  const { rows } = await db.query<RuleRow>(
    `SELECT v.finding_id, v.ruleset_id, r.engine, r.name, v.rule_id, v.version, 0 AS open,
            r.archived_at IS NULL AND EXISTS (SELECT 1 FROM profile_rulesets pr WHERE pr.ruleset_id = r.id) AS active
       FROM variant_rules v JOIN rulesets r ON r.id = v.ruleset_id WHERE v.finding_id = ANY($1::uuid[]) ORDER BY v.created_at DESC, v.rule_id`, [ids])
  return rows
}

/** Résultats qui peuvent être une variante d'au moins une origine : même règle, même faille ou règle gardée. */
async function candidates(db: Queryable, from: Indexed[], rules: RuleRow[]): Promise<{ rows: Indexed[], truncated: boolean }> {
  const { rows } = await db.query<Row>(
    `SELECT ${COLUMNS} FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE ${ELIGIBLE} AND f.status IN ('new', 'accepted', 'confirmed', 'false-positive')
        AND (f.rule_id = ANY($2::text[]) OR f.cwe && $3::text[])
      ORDER BY (${EFFECTIVE_STATUS} = 'new') DESC, f.updated_at DESC, f.id LIMIT $4`,
    [[...VARIANT_CATEGORIES], [...new Set([...from.map(o => o.rule_id), ...rules.map(r => r.rule_id)])],
      [...new Set(from.flatMap(o => o.cwe).filter(c => !BROAD_CWE.has(c)))], MAX_CANDIDATES + 1])
  return { rows: rows.slice(0, MAX_CANDIDATES).map(index), truncated: rows.length > MAX_CANDIDATES }
}

const view = (r: Row) => ({ id: r.id, project_id: r.project_id, project_name: r.project_name, tool: r.tool, rule_id: r.rule_id, title: r.title, severity: r.severity, path: r.path, start_line: r.start_line })
const originView = (o: OriginRow): VariantOrigin => ({ ...view(o), cwe: o.cwe, confirmed_at: o.confirmed_at, confirmed_by: o.confirmed_by })

/** Résultats confirmés et nombre de variantes encore à traiter ; ceux qui en ont le plus d'abord. */
export async function listVariantOrigins(db: Queryable, projectId: string | null): Promise<{ items: VariantSummary[], truncated: boolean }> {
  const from = await origins(db, { projectId })
  if (!from.length) return { items: [], truncated: false }
  const rules = await rulesOf(db, from.map(o => o.id))
  const found = await candidates(db, from, rules)
  // Rangés par règle et par faille : chaque origine ne parcourt que ses candidats.
  const by = new Map<string, Indexed[]>()
  for (const c of found.rows) {
    if (c.status !== 'new') continue
    for (const k of new Set([`r:${c.rule_id}`, ...c.cwe.map(x => `c:${x}`)])) {
      const at = by.get(k)
      if (at) at.push(c)
      else by.set(k, [c])
    }
  }
  const items = from.map((o) => {
    const own = rules.filter(r => r.finding_id === o.id)
    const pool = new Set([`r:${o.rule_id}`, ...o.cwe.map(x => `c:${x}`)].flatMap(k => by.get(k) ?? []))
    if (own.length) for (const c of found.rows) if (c.status === 'new' && ownRule(own, c)) pool.add(c)
    let same = 0
    let other = 0
    for (const c of pool) {
      if (!variantKind(o, c, own)) continue
      if (c.project_id === o.project_id) same++
      else other++
    }
    return { ...originView(o), same_project: same, other_projects: other, rules: own.length }
  })
  items.sort((a, b) => b.same_project + b.other_projects - a.same_project - a.other_projects)
  return { items, truncated: found.truncated || from.length === MAX_ORIGINS }
}

const RANK: Record<VariantKind, number> = { pattern: 0, custom: 1, weakness: 2, rule: 3 }

/** Variantes d'un résultat confirmé ; null s'il n'est pas confirmé ou pas concerné. */
export async function variantsOf(db: Queryable, id: string): Promise<VariantDetail | null> {
  const [o] = await origins(db, { id })
  if (!o) return null
  const own = await rulesOf(db, [id])
  const found = await candidates(db, [o], own)
  const list: Variant[] = []
  const judged = { confirmed: 0, false_positive: 0 }
  for (const c of found.rows) {
    const kind = variantKind(o, c, own)
    if (!kind) continue
    if (c.status === 'new') list.push({ ...view(c), kind })
    else if (c.status === 'confirmed') judged.confirmed++
    else if (c.status === 'false-positive') judged.false_positive++
  }
  list.sort((a, b) => RANK[a.kind] - RANK[b.kind] || a.project_name.localeCompare(b.project_name) || (a.path ?? '').localeCompare(b.path ?? '') || (a.start_line ?? 0) - (b.start_line ?? 0))
  const same = list.filter(v => v.project_id === o.project_id)
  const other = list.filter(v => v.project_id !== o.project_id)
  return {
    origin: originView(o),
    same_project: same.slice(0, MAX_VARIANTS),
    other_projects: other.slice(0, MAX_VARIANTS),
    judged,
    rules: own.map(({ finding_id: _, engine, ...r }) => ({ ...r, open: found.rows.filter(c => c.status === 'new' && !sameDefect(o, c) && ownRule([{ ...r, engine }], c)).length })),
    truncated: found.truncated || same.length > MAX_VARIANTS || other.length > MAX_VARIANTS,
  }
}

/** Règle proposée par IA (I12) et gardée par un administrateur pour ce résultat. */
export async function keepVariantRule(db: Queryable, a: { findingId: string, rulesetId: string, ruleId: string, version: number, userId: number }): Promise<void> {
  await db.query(
    `INSERT INTO variant_rules (finding_id, ruleset_id, rule_id, version, created_by) SELECT f.id, r.id, $3, $4, $5 FROM findings f, rulesets r WHERE f.id = $1 AND r.id = $2
     ON CONFLICT (finding_id, ruleset_id, rule_id) DO UPDATE SET version = excluded.version, created_by = excluded.created_by, created_at = now()`,
    [a.findingId, a.rulesetId, a.ruleId, a.version, a.userId])
}
