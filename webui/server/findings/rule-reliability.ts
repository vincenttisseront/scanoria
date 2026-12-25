// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.5.0 (Q9) : fiabilité mesurée par règle d'outil, d'après les jugements des
// personnes (findings.human_label, posé par le déclencheur de la migration 054).
// - Taux de faux positifs = faux positifs / résultats jugés. Un tri en masse
//   (règle F4) n'est pas un jugement par résultat : il est compté à part.
// - En dessous de MIN_JUDGED jugements, rien n'est conclu (« learning »).
// - Les vulnérabilités de dépendances (une « règle » par CVE) ne sont comptées
//   que par outil : un taux par CVE ne dit rien de l'outil.
// - Une règle « noisy » peut être mise de côté : ses résultats quittent « À
//   corriger », jamais le verdict. Toujours simulé, motivé, daté, réversible.

import { z } from 'zod'
import { MODULE_ID_RE } from '#shared/schemas'
import type { Queryable } from '../utils/db'
import { writeAudit } from '../utils/audit'
import { intelJoin } from '../intel/lookup'
import { isoDay, isValidDay, MAX_EXCEPTION_DAYS } from './exceptions'
import { redact } from './redact'
import { PER_TOOL_ONLY, blockingSql, maskReasonSql, neverMaskedSql } from './todo-view'
import { commonDirGlob } from './triage-rules'

/** Jugements nécessaires avant de conclure sur une règle. */
export const MIN_JUDGED = 5
/** Part de faux positifs à partir de laquelle une règle est bruyante, et jusqu'à laquelle elle est fiable. */
export const NOISY_RATE = 0.8
export const RELIABLE_RATE = 0.2

export const RELIABILITY_STATES = ['noisy', 'mixed', 'reliable', 'learning'] as const
export type ReliabilityState = typeof RELIABILITY_STATES[number]

export function reliabilityState(real: number, falsePositive: number): ReliabilityState {
  const judged = real + falsePositive
  if (judged < MIN_JUDGED) return 'learning'
  const rate = falsePositive / judged
  if (rate >= NOISY_RATE) return 'noisy'
  return rate <= RELIABLE_RATE ? 'reliable' : 'mixed'
}

export interface RuleReliability {
  tool: string
  rule_id: string
  title: string
  category: string
  real: number
  false_positive: number
  /** Faux positifs posés par une règle de tri en masse : montrés, jamais dans le taux. */
  bulk_false_positive: number
  /** Résultats encore ouverts (nouveaux ou confirmés). */
  open: number
  projects: number
  state: ReliabilityState
  last_judged_at: string | null
  demotion_id: string | null
}

export interface ToolReliability { tool: string, real: number, false_positive: number, open: number, state: ReliabilityState }

const TS = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
/** Règles rendues au plus ; les plus jugées d'abord. */
export const MAX_RULES = 1000

const COUNTS = `count(*) FILTER (WHERE f.human_label = 'real')::int AS real,
            count(*) FILTER (WHERE f.human_label = 'false-positive')::int AS false_positive,
            count(*) FILTER (WHERE f.status IN ('new', 'confirmed') OR (f.status = 'accepted' AND f.status_until < current_date))::int AS open`

/** Mesure par outil et par règle, pour un projet ou pour toute l'appliance (projets actifs). */
export async function ruleReliability(db: Queryable, projectId: string | null): Promise<{ tools: ToolReliability[], rules: RuleReliability[], truncated: boolean }> {
  const where = 'WHERE p.archived_at IS NULL AND ($1::uuid IS NULL OR f.project_id = $1)'
  const tools = await db.query<Omit<ToolReliability, 'state'>>(
    `SELECT f.tool, ${COUNTS} FROM findings f JOIN projects p ON p.id = f.project_id ${where}
      GROUP BY f.tool HAVING count(f.human_label) > 0 ORDER BY count(f.human_label) DESC, f.tool`, [projectId])
  const rules = await db.query<Omit<RuleReliability, 'state'>>(
    `SELECT r.*, (SELECT d.id FROM rule_demotions d
                   WHERE d.tool = r.tool AND d.rule_id = r.rule_id AND d.revoked_at IS NULL AND d.expires_on >= current_date
                     AND (d.project_id IS NULL OR d.project_id = $1) ORDER BY d.project_id NULLS LAST LIMIT 1) AS demotion_id
       FROM (SELECT f.tool, f.rule_id, mode() WITHIN GROUP (ORDER BY f.title) AS title, mode() WITHIN GROUP (ORDER BY f.category) AS category, ${COUNTS},
                    count(*) FILTER (WHERE f.status = 'false-positive' AND f.triage_rule_id IS NOT NULL)::int AS bulk_false_positive,
                    count(DISTINCT f.project_id) FILTER (WHERE f.human_label IS NOT NULL)::int AS projects,
                    ${TS('max(f.human_label_at)')} AS last_judged_at
               FROM findings f JOIN projects p ON p.id = f.project_id ${where} AND f.category NOT IN ${PER_TOOL_ONLY}
              GROUP BY f.tool, f.rule_id
             HAVING count(f.human_label) > 0 OR bool_or(f.triage_rule_id IS NOT NULL)) r
      ORDER BY r.real + r.false_positive DESC, r.tool, r.rule_id LIMIT ${MAX_RULES + 1}`, [projectId])
  return {
    tools: tools.rows.map(t => ({ ...t, state: reliabilityState(t.real, t.false_positive) })),
    rules: rules.rows.slice(0, MAX_RULES).map(r => ({ ...r, state: reliabilityState(r.real, r.false_positive) })),
    truncated: rules.rows.length > MAX_RULES,
  }
}

export interface Judgement {
  id: string
  project_slug: string
  project_name: string
  title: string
  path: string | null
  start_line: number | null
  label: 'real' | 'false-positive'
  reason: string | null
  by: string | null
  at: string
}

/** Derniers jugements d'une règle, et le dossier commun de ses faux positifs s'il y en a un. */
export async function ruleJudgements(db: Queryable, q: { tool: string, rule_id: string, project_id: string | null }): Promise<{ items: Judgement[], false_positive_dir: string | null }> {
  const params = [q.tool, q.rule_id, q.project_id]
  const from = `FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE p.archived_at IS NULL AND f.tool = $1 AND f.rule_id = $2 AND ($3::uuid IS NULL OR f.project_id = $3)`
  const items = await db.query<Judgement>(
    `SELECT j.id, j.project_slug, j.project_name, j.title, j.path, j.start_line, j.label, j.reason, u.username AS by, ${TS('j.at')} AS at
       FROM (SELECT f.id, p.slug AS project_slug, p.name AS project_name, f.title, f.path, f.start_line, f.human_label AS label,
                    f.status_reason AS reason, f.human_label_by, f.human_label_at AS at ${from} AND f.human_label IS NOT NULL
              ORDER BY f.human_label_at DESC, f.id LIMIT 20) j
       LEFT JOIN users u ON u.id = j.human_label_by ORDER BY j.at DESC, j.id`, params)
  const paths = await db.query<{ path: string | null }>(`SELECT DISTINCT f.path ${from} AND f.human_label = 'false-positive'`, params)
  const dir = commonDirGlob(paths.rows.map(r => r.path))
  // Un vrai défaut dans le même dossier : une règle par chemin le cacherait aussi.
  const hidesReal = dir && (await db.query(`SELECT 1 ${from} AND f.human_label = 'real' AND starts_with(f.path, $4) LIMIT 1`, [...params, dir.slice(0, -2)])).rowCount
  return { items: items.rows, false_positive_dir: hidesReal ? null : dir }
}

/** Mesure d'une seule règle dans un projet, pour la fiche d'un résultat (null : aucun jugement, ou vulnérabilité). */
export async function findingRuleReliability(db: Queryable, findingId: string): Promise<{ real: number, false_positive: number, state: ReliabilityState } | null> {
  const r = await db.query<{ real: number, false_positive: number }>(
    `SELECT count(*) FILTER (WHERE o.human_label = 'real')::int AS real, count(*) FILTER (WHERE o.human_label = 'false-positive')::int AS false_positive
       FROM findings f JOIN findings o ON o.project_id = f.project_id AND o.tool = f.tool AND o.rule_id = f.rule_id AND o.id <> f.id AND o.human_label IS NOT NULL
      WHERE f.id = $1 AND f.category NOT IN ${PER_TOOL_ONLY}`, [findingId])
  const row = r.rows[0]
  return row && row.real + row.false_positive > 0 ? { ...row, state: reliabilityState(row.real, row.false_positive) } : null
}

// ---------------------------------------------------------------- mise de côté

export const demotionSchema = z.strictObject({
  /** null : toute l'appliance (administrateur seulement). */
  project_id: z.string().uuid().nullable(),
  tool: z.string().regex(MODULE_ID_RE),
  rule_id: z.string().trim().min(1).max(255),
  reason: z.string().trim().min(3).max(2000),
  expires_on: z.string().refine(isValidDay),
})
export type DemotionInput = z.infer<typeof demotionSchema>
export const demotionScopeSchema = demotionSchema.pick({ project_id: true, tool: true, rule_id: true })
export type DemotionScope = z.infer<typeof demotionScopeSchema>

export class DemotionError extends Error {
  constructor(public code: 'E_NOT_FOUND' | 'E_VALIDATION' | 'E_FORBIDDEN' | 'E_EXISTS', public detail: string | null = null) {
    super(code)
  }
}

/** Effet avant validation : résultats qui quitteraient « À corriger », et ceux qui y resteraient quand même. */
export async function simulateDemotion(db: Queryable, scope: DemotionScope): Promise<{ hidden: number, kept: number, projects: number }> {
  const r = await db.query<{ hidden: number, kept: number, projects: number }>(
    `SELECT count(*) FILTER (WHERE NOT x.kept)::int AS hidden, count(*) FILTER (WHERE x.kept)::int AS kept,
            count(DISTINCT x.project_id) FILTER (WHERE NOT x.kept)::int AS projects
       FROM (SELECT f.project_id, (${neverMaskedSql()} OR COALESCE(${blockingSql('f')}, false)) AS kept
               FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')}
              WHERE p.archived_at IS NULL AND ($1::uuid IS NULL OR f.project_id = $1) AND f.tool = $2 AND f.rule_id = $3
                AND ${maskReasonSql()} IS NULL) x`,
    [scope.project_id, scope.tool, scope.rule_id])
  return r.rows[0]!
}

export interface DemotionRow {
  id: string
  project_id: string | null
  project_name: string | null
  tool: string
  rule_id: string
  reason: string
  expires_on: string
  created_by: string | null
  created_at: string
}
const DEMOTION = `SELECT d.id, d.project_id, p.name AS project_name, d.tool, d.rule_id, d.reason, to_char(d.expires_on, 'YYYY-MM-DD') AS expires_on,
    u.username AS created_by, ${TS('d.created_at')} AS created_at
  FROM rule_demotions d LEFT JOIN projects p ON p.id = d.project_id LEFT JOIN users u ON u.id = d.created_by`

export async function listDemotions(db: Queryable, projectId: string | null): Promise<DemotionRow[]> {
  return (await db.query<DemotionRow>(
    `${DEMOTION} WHERE d.revoked_at IS NULL AND d.expires_on >= current_date AND ($1::uuid IS NULL OR d.project_id = $1 OR d.project_id IS NULL)
      ORDER BY d.created_at DESC, d.id LIMIT 500`, [projectId])).rows
}

interface Who { id: number, username: string, role: string, ip?: string | null }
const actorOf = (u: Who) => ({ type: 'user' as const, userId: u.id, username: u.username, ip: u.ip ?? null })

/** Un compte non humain ne juge pas une règle (même esprit que J15). */
async function requireHuman(db: Queryable, user: Who): Promise<void> {
  if (!(await db.query(`SELECT 1 FROM users WHERE id = $1 AND kind = 'human'`, [user.id])).rowCount) throw new DemotionError('E_FORBIDDEN')
}

export async function createDemotion(db: Queryable, input: DemotionInput, user: Who): Promise<DemotionRow> {
  if (input.expires_on < isoDay() || input.expires_on > isoDay(MAX_EXCEPTION_DAYS)) throw new DemotionError('E_VALIDATION', 'expires_on')
  if (input.project_id === null && user.role !== 'admin') throw new DemotionError('E_FORBIDDEN')
  await requireHuman(db, user)
  if (input.project_id && !(await db.query('SELECT 1 FROM projects WHERE id = $1', [input.project_id])).rowCount) throw new DemotionError('E_NOT_FOUND')
  // Une vulnérabilité n'est pas une règle : elle relève des exceptions (F5).
  const vulnerability = await db.query(
    `SELECT 1 FROM findings WHERE tool = $1 AND rule_id = $2 HAVING count(*) > 0 AND bool_and(category IN ${PER_TOOL_ONLY})`, [input.tool, input.rule_id])
  if (vulnerability.rowCount) throw new DemotionError('E_VALIDATION', 'rule_id')
  // Une mise de côté échue libère la place ; une active de même portée est un doublon.
  await db.query(`UPDATE rule_demotions SET revoked_at = now() WHERE revoked_at IS NULL AND expires_on < current_date
                    AND project_id IS NOT DISTINCT FROM $1 AND tool = $2 AND rule_id = $3`, [input.project_id, input.tool, input.rule_id])
  const reason = redact(input.reason)
  const r = await db.query<{ id: string }>(
    `INSERT INTO rule_demotions (project_id, tool, rule_id, reason, expires_on, created_by) VALUES ($1, $2, $3, $4, $5::date, $6)
     ON CONFLICT DO NOTHING RETURNING id`, [input.project_id, input.tool, input.rule_id, reason, input.expires_on, user.id])
  const id = r.rows[0]?.id
  if (!id) throw new DemotionError('E_EXISTS')
  await writeAudit(db, {
    actor: actorOf(user), action: 'rule-demotion.create', outcome: 'success', targetType: 'rule-demotion', targetId: id,
    details: { project_id: input.project_id, tool: input.tool, rule_id: input.rule_id, reason, expires_on: input.expires_on },
  })
  return (await db.query<DemotionRow>(`${DEMOTION} WHERE d.id = $1`, [id])).rows[0]!
}

export async function revokeDemotion(db: Queryable, id: string, user: Who): Promise<void> {
  const cur = (await db.query<{ project_id: string | null, tool: string, rule_id: string }>(
    'SELECT project_id, tool, rule_id FROM rule_demotions WHERE id = $1 AND revoked_at IS NULL FOR UPDATE', [id])).rows[0]
  if (!cur) throw new DemotionError('E_NOT_FOUND')
  if (cur.project_id === null && user.role !== 'admin') throw new DemotionError('E_FORBIDDEN')
  await requireHuman(db, user)
  await db.query('UPDATE rule_demotions SET revoked_at = now(), revoked_by = $2 WHERE id = $1', [id, user.id])
  await writeAudit(db, { actor: actorOf(user), action: 'rule-demotion.revoke', outcome: 'success', targetType: 'rule-demotion', targetId: id, details: { ...cur } })
}
