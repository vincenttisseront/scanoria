// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.5 (Q7) : fonctions de protection d'un projet.
// - Proposées d'après les faux positifs jugés par des personnes : la fonction que
//   traverse la valeur (data_flow[].calls), quand aucun vrai défaut ne la traverse.
// - Un opérateur ou .scanoria.yml demande ; un administrateur humain valide, avec un
//   motif et une date de fin. Un compte non humain ne valide jamais (J15).
// - Les fonctions validées partent dans un jeu réservé d'Opengrep : les résultats
//   concernés sont annotés, jamais supprimés, et le verdict les compte toujours.

import { createHash } from 'node:crypto'
import { z } from 'zod'
import {
  ALL_SANITIZER_CWES, SANITIZER_CWES, SANITIZER_LANGUAGES, isSanitizerName, type SanitizerLanguage, type SanitizerStatus,
} from '#shared/sanitizers'
import type { Queryable } from '../utils/db'
import { writeAudit } from '../utils/audit'
import { SANITIZERS_SLUG, type PlannedRuleset } from '../rulesets/store'
import { isoDay, isValidDay, MAX_EXCEPTION_DAYS } from './exceptions'
import type { DataFlowStep } from './parse'
import { redact } from './redact'

/** Faux positifs nécessaires avant de proposer une fonction. */
export const MIN_FALSE_POSITIVES = 2
/** Lignes lues au plus par le runner (MAX_SANITIZERS de sast_run.py). */
export const MAX_ACTIVE = 200
const MAX_FINDINGS = 5000
const MAX_EXAMPLES = 10
/** Plafond de jeux de règles par module (contrat 34). */
const MAX_RULESETS = 16

export class SanitizerError extends Error {
  constructor(public code: 'E_NOT_FOUND' | 'E_VALIDATION' | 'E_FORBIDDEN' | 'E_EXISTS', public detail: string | null = null) {
    super(code)
  }
}

// ---------------------------------------------------------------- lecture du chemin de la donnée

const EXTENSIONS: Record<string, SanitizerLanguage> = {
  js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript', ts: 'javascript', tsx: 'javascript', mts: 'javascript', cts: 'javascript',
  py: 'python', java: 'java', go: 'go', php: 'php',
}
export const languageOf = (path: string | null): SanitizerLanguage | null => EXTENSIONS[path?.split('.').pop()?.toLowerCase() ?? ''] ?? null

/** Fonctions courantes qui ne protègent de rien : jamais proposées (une personne peut toujours en déclarer une). */
const NOT_PROTECTIVE = new Set(`append call concat console.log decode encode execute fetch format get getheader getparameter getquery join json log map
open parse post print printf println push query read readfile render replace run send split sprintf str string strip then tostring trim upper lower`.split(/\s+/))

/** Nom tel qu'il s'écrit dans une règle ; null si l'appel ne peut pas en devenir une. */
export function callName(language: SanitizerLanguage, raw: string): string | null {
  const name = language === 'php' ? raw.split('->').pop()!.replace(/^(?:self|static|parent)::/, '') : raw.replace(/^(?:this|self|cls)\./, '')
  return isSanitizerName(language, name) ? name : null
}

const lastPart = (name: string) => name.split(/\.|::/).pop()!
/** « nettoie » vise aussi « utils.nettoie », comme les motifs transmis au moteur. */
const covers = (name: string, call: string) => name === call || (lastPart(name) === name && lastPart(call) === name)

interface FlowRow { id: string, path: string | null, start_line: number | null, cwe: string[], label: 'real' | 'false-positive' | null, open: boolean, marked: boolean, reason: string | null, data_flow: DataFlowStep[] }
interface FlowFinding extends Omit<FlowRow, 'data_flow'> { language: SanitizerLanguage, calls: string[] }

async function flowFindings(db: Queryable, projectId: string): Promise<FlowFinding[]> {
  const r = await db.query<FlowRow>(
    `SELECT f.id, f.path, f.start_line, f.cwe, f.human_label AS label, f.status IN ('new', 'confirmed') AS open,
            f.not_applicable IS NOT DISTINCT FROM 'project-sanitizer' AS marked, f.status_reason AS reason, f.data_flow
       FROM findings f WHERE f.project_id = $1 AND f.tool = 'opengrep' AND f.data_flow IS NOT NULL
      ORDER BY (f.human_label IS NOT NULL) DESC, f.path, f.start_line, f.id LIMIT ${MAX_FINDINGS}`, [projectId])
  return r.rows.flatMap(({ data_flow: flow, ...f }) => {
    const language = languageOf(f.path)
    if (!language) return []
    const calls = new Set(flow.flatMap(s => s.calls ?? []).map(c => callName(language, c)).filter(c => c !== null))
    return [{ ...f, language, calls: [...calls] }]
  })
}

export interface SanitizerExample { id: string, path: string | null, start_line: number | null, label: 'real' | 'false-positive' | null, reason: string | null }
export interface SanitizerEvidence {
  /** Résultats ouverts qui passent par la fonction, donc relus à la prochaine analyse. */
  open: number
  false_positive: number
  real: number
  examples: SanitizerExample[]
}
export interface SanitizerSuggestion extends SanitizerEvidence { language: SanitizerLanguage, cwe: string, function_name: string }

function evidenceOf(findings: FlowFinding[], language: SanitizerLanguage, cwe: string, name: string): SanitizerEvidence {
  const hits = findings.filter(f => f.language === language && f.cwe.includes(cwe) && f.calls.some(c => covers(name, c)))
  const rank = { 'real': 0, 'false-positive': 1 }
  return {
    open: hits.filter(f => f.open && !f.marked).length,
    false_positive: hits.filter(f => f.label === 'false-positive').length,
    real: hits.filter(f => f.label === 'real').length,
    // Les vrais défauts d'abord : ce sont eux qui contredisent la protection.
    examples: hits.sort((a, b) => (a.label ? rank[a.label] : 2) - (b.label ? rank[b.label] : 2)).slice(0, MAX_EXAMPLES)
      .map(({ id, path, start_line, label, reason }) => ({ id, path, start_line, label, reason })),
  }
}

/** Ce que les résultats du projet disent d'une fonction, avant de la déclarer. */
export async function sanitizerEvidence(db: Queryable, input: SanitizerTarget): Promise<SanitizerEvidence> {
  return evidenceOf(await flowFindings(db, input.project_id), input.language, input.cwe, input.function_name)
}

/** Fonctions traversées par au moins MIN_FALSE_POSITIVES faux positifs et aucun vrai défaut, ni déclarées, ni refusées, ni retirées. */
export async function suggestSanitizers(db: Queryable, projectId: string): Promise<SanitizerSuggestion[]> {
  const findings = await flowFindings(db, projectId)
  const known = await db.query<{ language: string, cwe: string, function_name: string }>(
    `SELECT language, cwe, function_name FROM project_sanitizers
      WHERE project_id = $1 AND (status IN ('requested', 'refused', 'revoked') OR (status = 'approved' AND expires_on >= current_date))`, [projectId])
  const out = new Map<string, SanitizerSuggestion>()
  for (const f of findings) {
    if (f.label !== 'false-positive') continue
    for (const cwe of f.cwe.filter(c => SANITIZER_CWES[f.language].includes(c))) {
      for (const name of f.calls) {
        const key = `${f.language} ${cwe} ${name}`
        if (out.has(key) || NOT_PROTECTIVE.has(name.toLowerCase()) || NOT_PROTECTIVE.has(lastPart(name).toLowerCase())
          || known.rows.some(k => k.language === f.language && k.cwe === cwe && covers(k.function_name, name))) continue
        out.set(key, { language: f.language, cwe, function_name: name, ...evidenceOf(findings, f.language, cwe, name) })
      }
    }
  }
  return [...out.values()].filter(s => s.false_positive >= MIN_FALSE_POSITIVES && s.real === 0)
    .sort((a, b) => b.open - a.open || b.false_positive - a.false_positive || a.function_name.localeCompare(b.function_name)).slice(0, 50)
}

// ---------------------------------------------------------------- déclarations

const target = z.strictObject({
  project_id: z.string().uuid(),
  language: z.enum(SANITIZER_LANGUAGES),
  cwe: z.enum(ALL_SANITIZER_CWES),
  function_name: z.string().trim().min(1).max(404),
})
const checkTarget = (v: { language: SanitizerLanguage, cwe: string, function_name: string }, ctx: z.RefinementCtx) => {
  if (!SANITIZER_CWES[v.language].includes(v.cwe)) ctx.addIssue({ code: 'custom', path: ['cwe'], message: 'not tracked for this language' })
  if (!isSanitizerName(v.language, v.function_name)) ctx.addIssue({ code: 'custom', path: ['function_name'], message: 'invalid function name' })
}
export const sanitizerTargetSchema = target.superRefine(checkTarget)
export type SanitizerTarget = z.infer<typeof sanitizerTargetSchema>
const why = z.string().trim().min(3).max(2000)
export const sanitizerSchema = target.extend({ reason: why, expires_on: z.string().refine(isValidDay) }).superRefine(checkTarget)
export type SanitizerInput = z.infer<typeof sanitizerSchema>
export const sanitizerDecisionSchema = z.strictObject({ decision: z.enum(['approved', 'refused']), reason: why })

export interface SanitizerRow {
  id: string
  project_id: string
  project_name: string
  language: SanitizerLanguage
  cwe: string
  function_name: string
  status: SanitizerStatus
  reason: string
  expires_on: string
  expired: boolean
  requested_by: string | null
  requested_via: string | null
  requested_at: string
  decided_by: string | null
  decision_reason: string | null
}
const TS = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
const ROW = `SELECT s.id, s.project_id, p.name AS project_name, s.language, s.cwe, s.function_name, s.status, s.reason,
    to_char(s.expires_on, 'YYYY-MM-DD') AS expires_on, s.expires_on < current_date AS expired, u.username AS requested_by, s.requested_via,
    ${TS('s.requested_at')} AS requested_at, d.username AS decided_by, s.decision_reason
  FROM project_sanitizers s JOIN projects p ON p.id = s.project_id LEFT JOIN users u ON u.id = s.requested_by LEFT JOIN users d ON d.id = s.decided_by`

/** Demandes en attente et fonctions validées (échues comprises), d'un projet ou de tous. */
export async function listSanitizers(db: Queryable, projectId: string | null): Promise<SanitizerRow[]> {
  return (await db.query<SanitizerRow>(
    `${ROW} WHERE p.archived_at IS NULL AND s.status IN ('requested', 'approved') AND ($1::uuid IS NULL OR s.project_id = $1)
      ORDER BY s.status = 'approved', s.requested_at DESC, s.id LIMIT 500`, [projectId])).rows
}

interface Who { id: number, username: string, role: string, ip?: string | null }
const actorOf = (u: Who) => ({ type: 'user' as const, userId: u.id, username: u.username, ip: u.ip ?? null })
const isHuman = async (db: Queryable, id: number) => !!(await db.query(`SELECT 1 FROM users WHERE id = $1 AND kind = 'human'`, [id])).rowCount
const rowOf = async (db: Queryable, id: string) => (await db.query<SanitizerRow>(`${ROW} WHERE s.id = $1`, [id])).rows[0]!

/** Le runner n'en lit pas plus : refuser vaut mieux qu'ignorer en silence. */
async function checkRoom(db: Queryable, projectId: string): Promise<void> {
  const r = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM project_sanitizers WHERE project_id = $1 AND status = 'approved' AND expires_on >= current_date`, [projectId])
  if (r.rows[0]!.n >= MAX_ACTIVE) throw new SanitizerError('E_VALIDATION', 'project_id')
}

/** Ajoute une fonction : validée d'emblée par un administrateur humain, demandée par tout autre compte. */
export async function createSanitizer(db: Queryable, input: SanitizerInput, user: Who): Promise<SanitizerRow> {
  if (input.expires_on < isoDay() || input.expires_on > isoDay(MAX_EXCEPTION_DAYS)) throw new SanitizerError('E_VALIDATION', 'expires_on')
  if (!(await db.query('SELECT 1 FROM projects WHERE id = $1 AND archived_at IS NULL', [input.project_id])).rowCount) throw new SanitizerError('E_NOT_FOUND')
  const approved = user.role === 'admin' && await isHuman(db, user.id)
  const key = [input.project_id, input.language, input.cwe, input.function_name]
  // Une validation échue libère la place.
  await db.query(
    `UPDATE project_sanitizers SET status = 'revoked' WHERE project_id = $1 AND language = $2 AND cwe = $3 AND function_name = $4
        AND status = 'approved' AND expires_on < current_date`, key)
  await checkRoom(db, input.project_id)
  const reason = redact(input.reason)
  const r = await db.query<{ id: string }>(
    `INSERT INTO project_sanitizers (project_id, language, cwe, function_name, status, reason, expires_on, requested_by, decided_by, decided_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7::date, $8, $9, CASE WHEN $5 = 'approved' THEN now() END) ON CONFLICT DO NOTHING RETURNING id`,
    [...key, approved ? 'approved' : 'requested', reason, input.expires_on, user.id, approved ? user.id : null])
  const id = r.rows[0]?.id
  if (!id) throw new SanitizerError('E_EXISTS')
  await writeAudit(db, {
    actor: actorOf(user), action: approved ? 'sanitizer.create' : 'sanitizer.request', outcome: 'success', targetType: 'sanitizer', targetId: id,
    details: { project_id: input.project_id, language: input.language, cwe: input.cwe, function_name: input.function_name, reason, expires_on: input.expires_on },
  })
  return rowOf(db, id)
}

type Current = Pick<SanitizerRow, 'project_id' | 'language' | 'cwe' | 'function_name' | 'expired' | 'status'> & { requested_by_id: number | null }
async function lockRow(db: Queryable, id: string): Promise<Current> {
  const r = await db.query<Current>(
    `SELECT project_id, language, cwe, function_name, status, expires_on < current_date AS expired, requested_by::int AS requested_by_id
       FROM project_sanitizers WHERE id = $1 AND status IN ('requested', 'approved') FOR UPDATE`, [id])
  if (!r.rows[0]) throw new SanitizerError('E_NOT_FOUND')
  return r.rows[0]
}

export async function decideSanitizer(db: Queryable, id: string, input: z.infer<typeof sanitizerDecisionSchema>, user: Who): Promise<SanitizerRow> {
  if (user.role !== 'admin' || !(await isHuman(db, user.id))) throw new SanitizerError('E_FORBIDDEN')
  const cur = await lockRow(db, id)
  if (cur.status !== 'requested') throw new SanitizerError('E_NOT_FOUND')
  if (input.decision === 'approved' && cur.expired) throw new SanitizerError('E_VALIDATION', 'expires_on')
  if (input.decision === 'approved') await checkRoom(db, cur.project_id)
  const reason = redact(input.reason)
  await db.query('UPDATE project_sanitizers SET status = $2, decided_by = $3, decided_at = now(), decision_reason = $4 WHERE id = $1', [id, input.decision, user.id, reason])
  await writeAudit(db, {
    actor: actorOf(user), action: 'sanitizer.decide', outcome: 'success', targetType: 'sanitizer', targetId: id,
    details: { project_id: cur.project_id, language: cur.language, cwe: cur.cwe, function_name: cur.function_name, decision: input.decision, reason },
  })
  return rowOf(db, id)
}

/** Retrait d'une fonction validée (administrateur) ou de sa propre demande. */
export async function revokeSanitizer(db: Queryable, id: string, user: Who): Promise<void> {
  const cur = await lockRow(db, id)
  if (user.role !== 'admin' && !(cur.status === 'requested' && cur.requested_by_id === user.id)) throw new SanitizerError('E_FORBIDDEN')
  await db.query(`UPDATE project_sanitizers SET status = 'revoked', decided_by = $2, decided_at = now() WHERE id = $1`, [id, user.id])
  // Les résultats annotés reviennent aussitôt dans « À corriger » ; la prochaine analyse
  // annote de nouveau ceux qu'une autre fonction protège.
  if (cur.status === 'approved') await db.query(`UPDATE findings SET not_applicable = NULL WHERE project_id = $1 AND not_applicable = 'project-sanitizer'`, [cur.project_id])
  await writeAudit(db, {
    actor: actorOf(user), action: 'sanitizer.revoke', outcome: 'success', targetType: 'sanitizer', targetId: id,
    details: { project_id: cur.project_id, language: cur.language, cwe: cur.cwe, function_name: cur.function_name },
  })
}

export interface ConfigSanitizer { language: SanitizerLanguage, cwe: string, function: string, reason: string, until?: string }
/** Fonctions déclarées dans .scanoria.yml : des demandes, jamais rejouées une fois jugées ou retirées. */
export async function requestFromConfig(db: Queryable, projectId: string, entries: ConfigSanitizer[], via: string, today: string): Promise<number> {
  const at = new Date(`${today}T00:00:00Z`)
  const max = isoDay(MAX_EXCEPTION_DAYS, at)
  let created = 0
  for (const e of entries) {
    const until = e.until ?? isoDay(180, at)
    if (until < today) continue
    const r = await db.query(
      `INSERT INTO project_sanitizers (project_id, language, cwe, function_name, status, reason, expires_on, requested_via)
       SELECT $1, $2, $3, $4, 'requested', $5, $6::date, $7
        WHERE NOT EXISTS (SELECT 1 FROM project_sanitizers WHERE project_id = $1 AND language = $2 AND cwe = $3 AND function_name = $4)
       ON CONFLICT DO NOTHING`, [projectId, e.language, e.cwe, e.function, redact(e.reason), until > max ? max : until, via.slice(0, 200)])
    created += r.rowCount ?? 0
  }
  return created
}

// ---------------------------------------------------------------- transmission au runner

/** Jeu réservé lu par sast_run.py ; null si le projet n'a aucune fonction validée en cours. */
export async function plannedSanitizers(db: Queryable, projectId: string, rulesets: PlannedRuleset[]): Promise<PlannedRuleset | null> {
  if (rulesets.filter(r => r.engine === 'opengrep').length >= MAX_RULESETS) return null
  const r = await db.query<{ line: string }>(
    `SELECT language || ' ' || cwe || ' ' || function_name AS line FROM project_sanitizers
      WHERE project_id = $1 AND status = 'approved' AND expires_on >= current_date ORDER BY decided_at, id LIMIT ${MAX_ACTIVE}`, [projectId])
  if (!r.rows.length) return null
  const lines = r.rows.map(x => `  - ${x.line}\n`).sort((a, b) => (a < b ? -1 : 1))
  const content = `rules: []\n${SANITIZERS_SLUG}:\n${lines.join('')}`
  const sha256 = createHash('sha256').update(content, 'utf8').digest('hex')
  await db.query('INSERT INTO sanitizer_sets (sha256, content) VALUES ($1, $2) ON CONFLICT DO NOTHING', [sha256, content])
  return { slug: SANITIZERS_SLUG, engine: 'opengrep', version: 1, sha256 }
}
