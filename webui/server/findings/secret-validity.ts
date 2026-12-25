// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.3 (Q6) : conclusions du module d'appoint secret-check rattachées aux
// secrets déjà trouvés par les autres modules, par fichier et par ligne. La
// sortie du module ne contient ni valeur ni extrait ; rien d'autre que l'état
// et la date n'en est gardé. Ni la gravité ni le verdict ne changent.

import { join } from 'node:path'
import type { SecretValidity, ValidityGroup } from '#shared/secret-validity'
import { DATED_STATES, VALIDITY_STATES } from '#shared/secret-validity'
import type { Queryable } from '../utils/db'
import { readContainedFile, readResult, resultDir, resultsRoot } from '../scans/files'
import { normalizePath } from './normalize'

export const SECRET_CHECK_MODULE = 'secret-check'
const MAX_BYTES = 8 * 1024 * 1024
const MAX_FACTS = 5000
const DATE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/

export interface SecretFact extends SecretValidity {
  kind: string
  path: string
  line: number
}
/** Date réelle entre 1990 et 2200 : PostgreSQL refuserait le 31 février que JavaScript décale au 3 mars. */
function realDate(v: unknown): string | null {
  if (typeof v !== 'string' || !DATE_RE.test(v) || v < '1990' || v >= '2200') return null
  const t = Date.parse(v)
  return !Number.isNaN(t) && new Date(t).toISOString() === v.replace('Z', '.000Z') ? v : null
}

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Obj : {})
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

/** Faits d'une sortie de secret-check ; null si le document n'en est pas une. Une entrée douteuse est écartée. */
export function parseSecretCheck(doc: unknown): SecretFact[] | null {
  const run = obj(list(obj(doc).runs)[0])
  if (obj(obj(run.tool).driver).name !== SECRET_CHECK_MODULE) return null
  const out: SecretFact[] = []
  for (const item of list(run.results).slice(0, MAX_FACTS)) {
    const r = obj(item)
    const kind = /^secret-check\/([a-z-]{1,30})$/.exec(typeof r.ruleId === 'string' ? r.ruleId : '')?.[1]
    const phys = obj(obj(list(r.locations)[0]).physicalLocation)
    const uri = obj(phys.artifactLocation).uri
    const path = typeof uri === 'string' ? normalizePath(uri) : null
    const line = obj(phys.region).startLine
    const props = obj(r.properties)
    const state = VALIDITY_STATES.find(s => s === props.state)
    const expires = realDate(props.expires_at)
    if (!kind || !path || !state || typeof line !== 'number' || !Number.isInteger(line) || line < 1 || DATED_STATES.includes(state) !== (expires !== null)) continue
    out.push({ kind, path, line, state, expires_at: expires })
  }
  return out
}

interface SecretRow { id: string, path: string | null, start_line: number | null, end_line: number | null, rule_id: string, secret_type: string | null }

/** Type de secret annoncé par l'outil, dans le vocabulaire du module ; null pour un type générique. */
function familyOf(row: Pick<SecretRow, 'rule_id' | 'secret_type'>): string | null {
  const name = `${row.secret_type ?? ''} ${row.rule_id}`.toLowerCase()
  if (/fine.?grained/.test(name)) return null
  const known: [RegExp, string][] = [[/jwt|json.?web.?token/, 'jwt'], [/private.?key/, 'private-key'], [/github/, 'github'], [/npm/, 'npm'], [/aws/, 'aws'], [/stripe/, 'stripe'], [/azure|cosmos|storage.?account/, 'known']]
  return known.find(([re]) => re.test(name))?.[1] ?? null
}

/** Sans type reconnu, le fait peut venir d'un voisin de ligne : seul un état qui n'écarte pas le secret est repris. */
const SAFE_WITHOUT_TYPE: readonly string[] = ['no-expiry', 'checksum-ok', 'encrypted']

/** Conclusion pour un secret : celle des faits de ses lignes, s'ils disent tous la même chose ; sinon null. */
export function validityFor(row: SecretRow, facts: SecretFact[]): SecretValidity | null {
  if (!row.path || !row.start_line) return null
  const family = familyOf(row)
  const end = Math.max(row.end_line ?? row.start_line, row.start_line)
  const here = facts.filter(f => f.path === row.path && f.line >= row.start_line! && f.line <= end)
  const same = family ? here.filter(f => f.kind === family) : here
  const [first] = same
  if (!first || same.some(f => f.state !== first.state || f.expires_at !== first.expires_at)) return null
  if (!family && !SAFE_WITHOUT_TYPE.includes(first.state)) return null
  return { state: first.state, expires_at: first.expires_at }
}

async function readFacts(scansDir: string, jobId: string): Promise<SecretFact[] | null> {
  try {
    const res = await readResult(scansDir, jobId)
    const m = res.kind === 'ok' ? res.result.modules.find(x => x.id === SECRET_CHECK_MODULE) : null
    const rel = m?.status === 'ok' ? m.outputs?.sarif : null
    if (typeof rel !== 'string') return null
    const raw = await readContainedFile(resultsRoot(scansDir), join(resultDir(scansDir, jobId), rel), MAX_BYTES)
    return Buffer.isBuffer(raw) ? parseSecretCheck(JSON.parse(raw.toString('utf8'))) : null
  }
  catch (err) {
    console.error('[secrets] offline validity unreadable:', (err as Error).message)
    return null
  }
}

/** Après l'ingestion : conclusions des secrets vus dans le code de cette analyse. Ne lève jamais. */
export async function recordSecretValidity(db: Queryable, input: { scanId: string, projectId: string, scansDir: string }): Promise<number> {
  try {
    const s = await db.query<{ job_id: string | null }>('SELECT job_id FROM scans WHERE id = $1 AND project_id = $2', [input.scanId, input.projectId])
    const jobId = s.rows[0]?.job_id
    if (!jobId) return 0
    // Sans relecture (module retiré, en échec), le secret a pu être remplacé à la même ligne : aucune conclusion.
    const facts = await readFacts(input.scansDir, jobId) ?? []
    // Un secret vu dans l'historique seulement garde sa conclusion d'avant : son fichier n'a pas été relu.
    const { rows } = await db.query<SecretRow>(
      `SELECT f.id, f.path, f.start_line, f.end_line, f.rule_id, f.secret_type
         FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
        WHERE sf.scan_id = $1 AND f.project_id = $2 AND f.secret_type IS NOT NULL AND NOT f.historical`,
      [input.scanId, input.projectId])
    const update = rows.map(r => ({ id: r.id, validity: validityFor(r, facts) }))
    await db.query(
      `UPDATE findings f SET secret_validity = NULLIF(x.validity, 'null'::jsonb)
         FROM jsonb_to_recordset($1::jsonb) AS x(id uuid, validity jsonb)
        WHERE f.id = x.id AND f.secret_validity IS DISTINCT FROM NULLIF(x.validity, 'null'::jsonb)`, [JSON.stringify(update)])
    return update.filter(u => u.validity).length
  }
  catch (err) {
    console.error('[secrets] offline validity not recorded:', (err as Error).message)
    return 0
  }
}

/** Filtre de la liste, d'après l'état et la date du jour (mêmes groupes que shared/secret-validity.ts). */
export function validityClause(group: ValidityGroup): string {
  const state = `f.secret_validity->>'state'`
  const ended = `(f.secret_validity->>'expires_at')::timestamptz <= now()`
  const unusable = `(${state} IN ('checksum-bad', 'example', 'test', 'public') OR (${state} = 'expires' AND ${ended}))`
  const usable = `(${state} IN ('no-expiry', 'checksum-ok') OR (${state} IN ('expires', 'certificate') AND NOT ${ended}))`
  if (group === 'unusable') return `(f.secret_type IS NOT NULL AND COALESCE(${unusable}, false))`
  if (group === 'usable') return `(f.secret_type IS NOT NULL AND COALESCE(${usable}, false))`
  return `(f.secret_type IS NOT NULL AND NOT COALESCE(${unusable} OR ${usable}, false))`
}
