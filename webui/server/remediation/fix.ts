// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, chantier C), correctif proposé par IA puis vérifié.
// 1. requestFix : pour un résultat SAST, IaC, Dockerfile ou workflow, lit le
//    fichier au commit analysé (client de forge, lecture seule), en joint un
//    extrait borné à la tâche IA propose-fix (masqué avant tout envoi). Rien
//    pour un projet « aucun envoi à l'IA » ni sans connecteur (enqueueAiTask).
// 2. materializeFix : une fois la tâche terminée, relit le fichier, vérifie
//    que l'extrait n'a pas changé, construit le diff unifié à partir des
//    remplacements de lignes du modèle (diff.ts), enregistre la remédiation
//    « proposed » puis lance la vérification (contrat 46, verify.ts).
// Le modèle ne rédige jamais le diff et ne décide rien : seul un correctif
// vérifié par le scanner devient une PR brouillon (pr.ts, contrat 45).

import type { Queryable } from '../utils/db'
import { enqueueAiTask, AI_PRIORITY } from '../ai/enqueue'
import { excerptSha256, FIX_CATEGORIES, FixContext, MAX_EXCERPT_BYTES, MAX_EXCERPT_LINES, ProposeFixOutput } from '../ai/tasks/propose-fix'
import { buildUnifiedDiff, checkDiff, applyText, DiffError, MAX_FILE_BYTES } from './diff'
import { parsePlan } from '../scans/plan'
import { verifyFix, VerifyError } from './verify'
import { projectRemediationAccess } from './renovate'
import { remediationWriter, type RemediationWriter } from '../forges/remediation'

export type FixErrorCode = 'E_FIX_NOT_ELIGIBLE' | 'E_FIX_ACTIVE' | 'E_FIX_SOURCE' | 'E_FIX_FORGE' | 'E_FIX_AI_UNAVAILABLE'

export class FixError extends Error {
  constructor(readonly code: FixErrorCode, message?: string) {
    super(message ?? code)
  }
}

const CONTEXT_AROUND = 40
const LANGUAGES: [RegExp, string][] = [
  [/\.py$/, 'python'], [/\.(m?js|cjs|jsx)$/, 'javascript'], [/\.tsx?$/, 'typescript'], [/\.go$/, 'go'], [/\.java$/, 'java'],
  [/\.rb$/, 'ruby'], [/\.php$/, 'php'], [/\.cs$/, 'csharp'], [/\.rs$/, 'rust'], [/\.(sh|bash)$/, 'shell'], [/\.tf$/, 'terraform'],
  [/\.ya?ml$/, 'yaml'], [/(^|\/)Dockerfile[^/]*$|\.dockerfile$/, 'dockerfile'], [/\.json$/, 'json'], [/\.kt$/, 'kotlin'],
]

export function languageOf(path: string): string | null {
  return LANGUAGES.find(([re]) => re.test(path))?.[1] ?? null
}

/** Fenêtre de l'extrait autour du résultat : au plus MAX_EXCERPT_LINES lignes et MAX_EXCERPT_BYTES octets. */
export function excerptWindow(lines: string[], startLine: number, endLine: number): { first: number, lines: string[] } | null {
  if (startLine < 1 || startLine > lines.length) return null
  const end = Math.min(lines.length, Math.max(startLine, endLine))
  let around = CONTEXT_AROUND
  for (;;) {
    const first = Math.max(1, startLine - around)
    const last = Math.min(lines.length, end + around, first + MAX_EXCERPT_LINES - 1)
    if (last < end) return null
    const part = lines.slice(first - 1, last)
    if (part.every(l => l.length <= 2_000) && Buffer.byteLength(part.join('\n'), 'utf8') <= MAX_EXCERPT_BYTES) return { first, lines: part }
    if (around === 0) return null
    around = Math.floor(around / 2)
  }
}

interface FindingRow {
  id: string
  project_id: string
  tool: string
  category: string
  severity: string
  path: string | null
  start_line: number | null
  end_line: number | null
  secret_type: string | null
  status: string
  last_scan_id: string | null
}

async function eligibleFinding(db: Queryable, findingId: string): Promise<FindingRow> {
  const r = await db.query<FindingRow>(
    `SELECT id::text, project_id::text, tool, category, severity, path, start_line, end_line, secret_type, status, last_scan_id::text
       FROM findings WHERE id = $1`, [findingId])
  const f = r.rows[0]
  if (!f || f.secret_type || !(FIX_CATEGORIES as readonly string[]).includes(f.category) || !f.path || !f.start_line
    || ['fixed', 'false-positive'].includes(f.status) || f.category === 'secrets') throw new FixError('E_FIX_NOT_ELIGIBLE')
  return f
}

/** Analyse de base : la dernière où le résultat est vu, terminée, sur Git, avec le module dans son plan. */
async function baseScan(db: Queryable, f: FindingRow): Promise<{ id: string, commit: string }> {
  const r = await db.query<{ id: string, commit_sha: string | null, plan: unknown }>(
    `SELECT s.id::text, s.commit_sha, s.plan FROM scans s
      WHERE s.id = $1 AND s.project_id = $2 AND s.status = 'done' AND s.plan IS NOT NULL`, [f.last_scan_id, f.project_id])
  const s = r.rows[0]
  const plan = s ? parsePlan(s.plan) : null
  const commit = s?.commit_sha ?? plan?.source.commit ?? null
  if (!s || !plan || plan.source.kind !== 'git' || !commit || !plan.modules.some(m => m.id === f.tool)) throw new FixError('E_FIX_SOURCE')
  return { id: s.id, commit }
}

export interface FixDeps {
  writer?: (projectId: string) => Promise<{ writer: RemediationWriter, repo: string } | null>
}

async function writerFor(db: Queryable, projectId: string, deps: FixDeps): Promise<{ writer: RemediationWriter, repo: string } | null> {
  if (deps.writer) return deps.writer(projectId)
  const acc = await projectRemediationAccess(db, projectId)
  return acc ? { writer: remediationWriter(acc.access, { consoleUrl: null }), repo: acc.repository } : null
}

async function readLines(w: { writer: RemediationWriter, repo: string }, commit: string, path: string): Promise<{ text: string, lines: string[] }> {
  const file = await w.writer.readFile(w.repo, commit, path, MAX_FILE_BYTES)
  if (!file) throw new FixError('E_FIX_SOURCE', 'file not found at the analysed commit')
  const lines = file.content.split('\n')
  if (file.content.endsWith('\n')) lines.pop()
  return { text: file.content, lines }
}

/**
 * Demande un correctif pour un résultat. Renvoie l'identifiant de la tâche IA.
 * `interactive` : demande d'une personne (priorité haute), sinon précalcul.
 */
export async function requestFix(db: Queryable, input: { findingId: string, requestedBy?: number | null, interactive?: boolean, locale?: 'fr' | 'en' }, deps: FixDeps = {}): Promise<string> {
  const f = await eligibleFinding(db, input.findingId)
  const active = await db.query(
    `SELECT 1 FROM remediations WHERE finding_id = $1 AND source = 'ai-fix' AND state IN ('proposed', 'verifying', 'verified', 'open') LIMIT 1`, [f.id])
  if (active.rowCount) throw new FixError('E_FIX_ACTIVE')
  const base = await baseScan(db, f)
  const w = await writerFor(db, f.project_id, deps)
  if (!w) throw new FixError('E_FIX_FORGE')
  const { lines } = await readLines(w, base.commit, f.path!)
  const win = excerptWindow(lines, f.start_line!, f.end_line ?? f.start_line!)
  if (!win) throw new FixError('E_FIX_SOURCE', 'the finding lines are not in the file or too long')
  const context: FixContext = {
    path: f.path!, first_line: win.first, lines: win.lines, excerpt_sha256: excerptSha256(win.lines), language: languageOf(f.path!), scan_id: base.id,
  }
  const id = await enqueueAiTask(db, {
    kind: 'propose-fix', subjectType: 'finding', subjectId: f.id, projectId: f.project_id,
    priority: input.interactive ? AI_PRIORITY.interactive : AI_PRIORITY.precompute,
    requestedBy: input.requestedBy ?? null, context, ...(input.locale ? { locale: input.locale } : {}),
  })
  if (!id) throw new FixError('E_FIX_AI_UNAVAILABLE')
  return id
}

/** Remplacements du modèle → éditions de lignes (fins de ligne du fichier conservées). */
export function editsToLines(out: ProposeFixOutput, crlf: boolean): { start: number, end: number, lines: string[] }[] {
  return out.edits.map((e) => {
    const lines = e.replacement.replace(/\n$/, '').split('\n')
    return { start: e.start_line, end: e.end_line, lines: crlf ? lines.map(l => `${l}\r`) : lines }
  })
}

/**
 * Tâche propose-fix terminée → remédiation « proposed » puis vérification.
 * Renvoie l'identifiant de la remédiation, ou null si la proposition est
 * écartée (fichier changé, diff refusé) : rien n'est alors montré comme correctif.
 */
export async function materializeFix(db: Queryable, taskId: string, deps: FixDeps = {}): Promise<string | null> {
  const t = await db.query<{ subject_id: string, project_id: string, context: unknown, output: unknown, status: string }>(
    `SELECT subject_id, project_id::text, context, output, status FROM ai_tasks WHERE id = $1 AND kind = 'propose-fix'`, [taskId])
  const task = t.rows[0]
  if (!task || task.status !== 'done') return null
  const done = await db.query('SELECT 1 FROM remediations WHERE ai_task_id = $1 LIMIT 1', [taskId])
  if (done.rowCount) return null
  const ctx = FixContext.safeParse(task.context)
  const out = ProposeFixOutput.safeParse(task.output)
  if (!ctx.success || !out.success) return null
  const f = await eligibleFinding(db, task.subject_id).catch(() => null)
  if (!f || f.project_id !== task.project_id || f.path !== ctx.data.path) return null
  const s = await db.query<{ commit_sha: string | null, plan: unknown }>(
    `SELECT commit_sha, plan FROM scans WHERE id = $1 AND project_id = $2 AND status = 'done'`, [ctx.data.scan_id, f.project_id])
  const commit = s.rows[0]?.commit_sha ?? parsePlan(s.rows[0]?.plan)?.source.commit ?? null
  const insert = async (state: 'proposed' | 'rejected', extra: { diff?: string, error?: string }) => {
    const r = await db.query<{ id: string }>(
      `INSERT INTO remediations (project_id, source, finding_id, state, source_scan_id, ai_task_id, error)
       VALUES ($1, 'ai-fix', $2, $3, $4, $5, $6) RETURNING id::text`,
      [f.project_id, f.id, state, ctx.data.scan_id, taskId, extra.error?.slice(0, 1000) ?? null])
    return r.rows[0]!.id
  }
  if (!commit) return insert('rejected', { error: 'E_FIX_SOURCE: analysed commit unknown' })
  const w = await writerFor(db, f.project_id, deps)
  if (!w) return null // forge momentanément indisponible : nouvel essai au prochain passage
  const { text, lines } = await readLines(w, commit, f.path!)
  const part = lines.slice(ctx.data.first_line - 1, ctx.data.first_line - 1 + ctx.data.lines.length)
  if (excerptSha256(part) !== ctx.data.excerpt_sha256) return insert('rejected', { error: 'E_FIX_SOURCE: file differs from the excerpt sent' })
  let diff: string
  try {
    diff = buildUnifiedDiff(f.path!, text, editsToLines(out.data, /\r$/.test(lines[0] ?? '')))
    const files = checkDiff(diff, f.path!)
    applyText(text, files[0]!.hunks)
  }
  catch (e) {
    if (!(e instanceof DiffError)) throw e
    return insert('rejected', { error: `${e.code}: ${e.message}` })
  }
  // Une seule remédiation IA active par résultat (index remediations_ai_active).
  const id = await insert('proposed', {}).catch((e: unknown) => {
    if ((e as { code?: string })?.code === '23505') return null
    throw e
  })
  if (!id) return null
  try {
    await verifyFix(db, id, diff)
  }
  catch (e) {
    if (!(e instanceof VerifyError)) throw e
    if (e.code !== 'E_PATCH_INVALID') {
      await db.query(`UPDATE remediations SET state = 'error', error = $2, updated_at = now() WHERE id = $1 AND state = 'proposed'`, [id, `${e.code}: ${e.message}`.slice(0, 1000)])
    }
  }
  return id
}
