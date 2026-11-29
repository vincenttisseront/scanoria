// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I4 (0.9, chantier C), vérification d'un correctif (contrat 46).
// verifyFix(db, remediationId, diff) :
// 1. le diff est contrôlé (bornes, fichiers interdits, exceptions en ligne :
//    diff.ts, mêmes règles que scanoria/patch.py côté runner) ;
// 2. une analyse « verify » est mise en file : plan d'origine réduit au seul
//    module du résultat (même empreinte d'image, mêmes bases déclarées), sur
//    le commit analysé, sans cache ; le runner applique le diff à sa copie
//    de travail puis lance le module dans son conteneur confiné (§ 6.4) ;
// 3. à son retour (recordVerifyModule), le correctif n'est « vérifié » que si
//    le résultat visé a disparu et qu'aucun résultat nouveau n'apparaît dans
//    les fichiers modifiés. Sinon il est « rejeté », avec la raison.
// Une analyse de vérification n'ingère rien, ne rend aucun verdict, ne publie
// aucun statut et ne déclenche aucune IA (comme les essais F13).

import { readOutput } from '../findings/ingest'
import { readModuleHints } from '../findings/manifest'
import { parseSarif } from '../findings/parse'
import { CATEGORIES } from '#shared/analysis'
import type { Queryable } from '../utils/db'
import { parsePlan, planTimeout, type ScanPlan } from '../scans/plan'
import { checkDiff, diffSha256, DiffError, type FilePatch, type Hunk } from './diff'

export const VERIFY_TRIGGER = 'verify'
/** Au-dessus des analyses par commit (30), sous les rejeux demandés (40). */
export const VERIFY_PRIORITY = 35
export const VERIFY_REF_PREFIX = 'verify:'
const MAX_EXAMPLES = 10

export type VerifyErrorCode = 'E_REMEDIATION_NOT_FOUND' | 'E_REMEDIATION_STATE' | 'E_REMEDIATION_SOURCE' | 'E_PATCH_INVALID'

export class VerifyError extends Error {
  constructor(readonly code: VerifyErrorCode, message?: string) {
    super(message ?? code)
  }
}

export interface Verification {
  /** Module rejoué et empreinte de l'image (G11). */
  module: string
  image_digest: string | null
  verify_scan_id: string
  target: { rule: string, path: string, line: number | null, gone: boolean }
  /** Résultats du module dans les fichiers modifiés, absents de l'analyse d'origine. */
  new_in_changed_files: { rule: string, path: string | null, line: number | null }[]
  changed_files: string[]
  verified: boolean
  reason: 'verified' | 'target-still-present' | 'new-findings' | 'module-failed' | 'output-invalid' | 'not-analysed'
  /** Fichiers modifiés que le module signale comme non analysés (reason not-analysed). */
  not_analysed?: string[]
}

export async function isVerifyScan(db: Queryable, scanId: string): Promise<boolean> {
  const r = await db.query<{ trigger: string }>('SELECT trigger FROM scans WHERE id = $1', [scanId])
  return r.rows[0]?.trigger === VERIFY_TRIGGER
}

/**
 * Numéro de ligne d'origine → plage dans le fichier corrigé, d'après les
 * seuls en-têtes des blocs (le diff est construit par la console à partir du
 * vrai fichier : ses numéros de ligne sont exacts).
 */
export function mapLineByHunks(hunks: Hunk[], line: number): { from: number, to: number } {
  let shift = 0
  for (const h of [...hunks].sort((a, b) => a.oldStart - b.oldStart)) {
    // Un bloc d'insertion pure (« -n,0 ») s'insère APRÈS la ligne n.
    const start = h.oldLines.length === 0 ? h.oldStart + 1 : h.oldStart
    const end = start + h.oldLines.length - 1
    if (line < start) break
    if (line <= end) {
      // Lignes de contexte en tête et en queue du bloc : correspondance exacte.
      let pre = 0
      while (pre < h.oldLines.length && pre < h.newLines.length && h.oldLines[pre] === h.newLines[pre]) pre++
      let post = 0
      while (post < h.oldLines.length - pre && post < h.newLines.length - pre
        && h.oldLines[h.oldLines.length - 1 - post] === h.newLines[h.newLines.length - 1 - post]) post++
      const k = line - start
      const nStart = start + shift
      if (k < pre) return { from: nStart + k, to: nStart + k }
      if (k >= h.oldLines.length - post) {
        const fromEnd = h.oldLines.length - 1 - k
        const n = nStart + h.newLines.length - 1 - fromEnd
        return { from: n, to: n }
      }
      const from = nStart + pre
      return { from, to: Math.max(from, nStart + h.newLines.length - post - 1) }
    }
    shift += h.newLines.length - h.oldLines.length
  }
  return { from: line + shift, to: line + shift }
}

/** Plan de vérification : celui de l'analyse d'origine, réduit au module du résultat. */
export function verifyPlan(orig: ScanPlan, moduleId: string): ScanPlan | null {
  const m = orig.modules.find(x => x.id === moduleId)
  if (!m || orig.source.kind !== 'git' || !orig.source.commit) return null
  const { after: _a, expected_ms: _e, ...mod } = m
  const { changed_files: _c, pr_base: _p, ...source } = orig.source
  return { ...orig, created_at: new Date().toISOString(), source: { ...source, history: 'shallow' }, modules: [{ ...mod, history: 'shallow' }], gaps: [], timeout_s: planTimeout([mod]) }
}

interface RemediationRow {
  id: string
  project_id: string
  source: string
  state: string
  finding_id: string | null
  source_scan_id: string | null
}

/**
 * Contrat 46 : contrôle le diff et met en file l'analyse de vérification.
 * Renvoie l'identifiant de l'analyse. Un diff refusé rejette la remédiation.
 */
export async function verifyFix(db: Queryable, remediationId: string, diff: string): Promise<string> {
  const r = await db.query<RemediationRow>(
    `SELECT id::text, project_id::text, source, state, finding_id::text, source_scan_id::text
       FROM remediations WHERE id = $1`, [remediationId])
  const rem = r.rows[0]
  if (!rem || rem.source !== 'ai-fix' || !rem.finding_id) throw new VerifyError('E_REMEDIATION_NOT_FOUND')
  if (rem.state !== 'proposed') throw new VerifyError('E_REMEDIATION_STATE')
  const f = await db.query<{ tool: string, path: string | null }>('SELECT tool, path FROM findings WHERE id = $1 AND project_id = $2', [rem.finding_id, rem.project_id])
  const finding = f.rows[0]
  if (!finding?.path) throw new VerifyError('E_REMEDIATION_SOURCE', 'finding has no file')
  try {
    checkDiff(diff, finding.path)
  }
  catch (e) {
    if (!(e instanceof DiffError)) throw e
    await db.query(
      `UPDATE remediations SET state = 'rejected', error = $2, verification = $3, updated_at = now() WHERE id = $1`,
      [rem.id, `${e.code}: ${e.message}`.slice(0, 1000), JSON.stringify({ verified: false, reason: 'patch-invalid', code: e.code })])
    throw new VerifyError('E_PATCH_INVALID', e.message)
  }
  const s = await db.query<{ id: string, ref: string, commit_sha: string | null, profile_id: string, gate_id: string, plan: unknown }>(
    `SELECT id::text, ref, commit_sha, profile_id::text, gate_id::text, plan FROM scans
      WHERE id = $1 AND project_id = $2 AND status = 'done' AND plan IS NOT NULL`, [rem.source_scan_id, rem.project_id])
  const src = s.rows[0]
  const orig = src ? parsePlan(src.plan) : null
  const plan = orig && verifyPlan(orig, finding.tool)
  if (!src || !plan) throw new VerifyError('E_REMEDIATION_SOURCE', 'the analysed commit or module is not available')
  // Réservation d'abord : deux appels concurrents ne lancent jamais deux vérifications.
  const claim = await db.query(
    `UPDATE remediations SET state = 'verifying', diff = $2, diff_sha256 = $3, error = NULL, updated_at = now()
      WHERE id = $1 AND state = 'proposed'`, [rem.id, diff, diffSha256(diff)])
  if (!claim.rowCount) throw new VerifyError('E_REMEDIATION_STATE')
  const ins = await db.query<{ id: string }>(
    `INSERT INTO scans (project_id, number, trigger, priority, ref, commit_sha, profile_id, gate_id, plan, replay_of, remediation_id)
     VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM scans WHERE project_id = $1), 'verify', $2, $3, $4, $5, $6, $7, $8, $9)
     RETURNING id::text`,
    [rem.project_id, VERIFY_PRIORITY, (VERIFY_REF_PREFIX + src.ref).slice(0, 255), src.commit_sha ?? plan.source.commit,
      src.profile_id, src.gate_id, JSON.stringify(plan), src.id, rem.id]).catch(async (e: unknown) => {
    await db.query(`UPDATE remediations SET state = 'error', error = 'E_REMEDIATION_SOURCE: verification scan not queued', updated_at = now() WHERE id = $1`, [rem.id])
    throw e
  })
  const scanId = ins.rows[0]!.id
  await db.query(`UPDATE remediations SET verify_scan_id = $2, updated_at = now() WHERE id = $1`, [rem.id, scanId])
  return scanId
}

/** Diff d'une analyse de vérification (contrat 46) : celui de la remédiation, recontrôlé. */
export async function verifyPatchFor(db: Queryable, scanId: string): Promise<{ diff: string, target_path: string } | null> {
  const r = await db.query<{ diff: string | null, diff_sha256: string | null, path: string | null }>(
    `SELECT r.diff, r.diff_sha256, f.path FROM scans s JOIN remediations r ON r.id = s.remediation_id
       JOIN findings f ON f.id = r.finding_id
      WHERE s.id = $1 AND s.trigger = 'verify' AND r.state = 'verifying' AND r.verify_scan_id = s.id`, [scanId])
  const row = r.rows[0]
  if (!row?.diff || !row.path || diffSha256(row.diff) !== row.diff_sha256) return null
  try {
    checkDiff(row.diff, row.path)
  }
  catch {
    return null
  }
  return { diff: row.diff, target_path: row.path }
}

interface Spot { rule: string, path: string | null, line: number | null, fingerprint: string }

/** Comparaison pure : le correctif est-il vérifié ? */
export function compareFix(input: {
  target: Spot
  before: Spot[]
  after: Spot[]
  files: FilePatch[]
}): Pick<Verification, 'target' | 'new_in_changed_files' | 'changed_files' | 'verified' | 'reason'> {
  const hunksOf = new Map(input.files.map(f => [f.path, f.hunks]))
  const changed = input.files.map(f => f.path)
  const near = (s: Spot, path: string | null, line: number | null) => {
    if (s.path !== path) return false
    const hunks = path ? hunksOf.get(path) : undefined
    if (s.line === null || line === null || !hunks) return s.line === line
    const m = mapLineByHunks(hunks, s.line)
    return line >= m.from && line <= m.to
  }
  const t = input.target
  const stillThere = input.after.some(a => a.fingerprint === t.fingerprint || (a.rule === t.rule && near(t, a.path, a.line)))
  const added = input.after.filter(a => a.path !== null && changed.includes(a.path)
    && !input.before.some(b => b.fingerprint === a.fingerprint || (b.rule === a.rule && near(b, a.path, a.line))))
  const verified = !stillThere && added.length === 0
  return {
    target: { rule: t.rule, path: t.path ?? '', line: t.line, gone: !stillThere },
    new_in_changed_files: added.slice(0, MAX_EXAMPLES).map(a => ({ rule: a.rule, path: a.path, line: a.line })),
    changed_files: changed,
    verified,
    reason: verified ? 'verified' : stillThere ? 'target-still-present' : 'new-findings',
  }
}

async function finishVerification(db: Queryable, scanId: string, v: Omit<Verification, 'verify_scan_id'>): Promise<void> {
  await db.query(
    `UPDATE remediations SET state = $2, verification = $3, verified_at = CASE WHEN $2 = 'verified' THEN now() ELSE NULL END,
            error = $4, updated_at = now()
      WHERE verify_scan_id = $1 AND state = 'verifying'`,
    [scanId, v.verified ? 'verified' : 'rejected', JSON.stringify({ ...v, verify_scan_id: scanId }), v.verified ? null : v.reason])
}

/**
 * Le module a-t-il signalé un échec d'exécution, ou un fichier modifié qu'il
 * n'a pas pu analyser (erreur de syntaxe introduite par le correctif…) ?
 * Notification SARIF qui nomme le fichier, ou qui le porte dans ses emplacements.
 */
export function unanalysedFiles(doc: unknown, paths: string[]): string[] | null {
  const runs = (doc as { runs?: unknown })?.runs
  if (!Array.isArray(runs)) return null
  const hit = new Set<string>()
  let failed = false
  for (const run of runs) {
    for (const inv of Array.isArray(run?.invocations) ? run.invocations as Record<string, unknown>[] : []) {
      if (inv?.executionSuccessful === false) failed = true
      const notes = [...(Array.isArray(inv?.toolExecutionNotifications) ? inv.toolExecutionNotifications : []),
        ...(Array.isArray(inv?.toolConfigurationNotifications) ? inv.toolConfigurationNotifications : [])] as Record<string, unknown>[]
      for (const n of notes.slice(0, 1000)) {
        const text = String((n?.message as { text?: unknown } | undefined)?.text ?? '').slice(0, 2000)
        const uris = (Array.isArray(n?.locations) ? n.locations as Record<string, unknown>[] : [])
          .map(l => String(((l?.physicalLocation as Record<string, unknown> | undefined)?.artifactLocation as { uri?: unknown } | undefined)?.uri ?? ''))
        for (const p of paths) {
          if (uris.some(u => u === p || u.endsWith(`/${p}`)) || text.includes(p)) hit.add(p)
        }
      }
    }
  }
  return failed ? paths : [...hit]
}

/** Sortie du module rejoué : compare à l'analyse d'origine et conclut la remédiation. Renvoie le nombre de résultats lus. */
export async function recordVerifyModule(db: Queryable, input: { scanId: string, moduleId: string, resultDir: string, outputs: Record<string, string>, imageDigest: string | null }): Promise<number> {
  const s = await db.query<{ replay_of: string | null, diff: string | null, module_version: string | null, finding: Record<string, unknown> | null }>(
    `SELECT s.replay_of::text, r.diff, sm.module_version,
            jsonb_build_object('rule', f.rule_id, 'path', f.path, 'line', f.start_line, 'fingerprint', f.fingerprint) AS finding
       FROM scans s JOIN remediations r ON r.id = s.remediation_id
       LEFT JOIN findings f ON f.id = r.finding_id
       LEFT JOIN scan_modules sm ON sm.scan_id = s.id AND sm.module_id = $2
      WHERE s.id = $1 AND s.trigger = 'verify'`, [input.scanId, input.moduleId])
  const row = s.rows[0]
  if (!row?.diff || !row.finding) throw new Error('not a verification scan')
  const files = checkDiff(row.diff, row.finding.path as string)
  const hints = await readModuleHints(input.moduleId, row.module_version)
  const ctx = { moduleId: input.moduleId, moduleCategories: hints.categories.filter(c => (CATEGORIES as readonly string[]).includes(c)) }
  const rel = input.outputs.sarif
  if (!rel) throw new Error('no SARIF output')
  const { doc, error } = await readOutput(input.resultDir, rel)
  if (error) throw new Error(`output sarif: ${error.code}`)
  const out = parseSarif(doc, ctx)
  if (out.issues.some(i => i.code === 'invalid-document' || i.code === 'truncated')) throw new Error('output sarif: invalid or truncated')
  // Un fichier modifié que l'outil n'a pas analysé ne prouve rien : rejeté, jamais « vérifié ».
  const skipped = out.issues.some(i => i.code === 'tool-error') ? files.map(f => f.path) : unanalysedFiles(doc, files.map(f => f.path)) ?? []
  if (skipped.length) {
    await finishVerification(db, input.scanId, { module: input.moduleId, image_digest: input.imageDigest, verified: false, reason: 'not-analysed',
      changed_files: files.map(f => f.path), new_in_changed_files: [], not_analysed: skipped,
      target: { rule: String(row.finding.rule), path: String(row.finding.path), line: (row.finding.line as number | null) ?? null, gone: false } })
    return 0
  }
  const after: Spot[] = out.findings.map(f => ({ rule: f.ruleId, path: f.path, line: f.startLine, fingerprint: f.fingerprint }))
  const o = await db.query<Spot>(
    `SELECT f.rule_id AS rule, f.path, f.start_line AS line, f.fingerprint FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
      WHERE sf.scan_id = $1 AND f.tool = $2`, [row.replay_of, input.moduleId])
  const fd = row.finding
  const cmp = compareFix({
    target: { rule: String(fd.rule), path: (fd.path as string | null) ?? null, line: (fd.line as number | null) ?? null, fingerprint: String(fd.fingerprint) },
    before: o.rows,
    after,
    files,
  })
  await finishVerification(db, input.scanId, { module: input.moduleId, image_digest: input.imageDigest, ...cmp })
  return after.length
}

/** Fin d'une analyse de vérification : ni verdict ni statut ; échec du module = correctif non vérifié. */
export async function concludeVerify(db: Queryable, scanId: string, outcome: { status: 'done' | 'error', error: unknown }): Promise<void> {
  const r = await db.query<{ remediation_id: string }>(
    `UPDATE scans SET status = $2, verdict = NULL, verdict_details = NULL, error = $3, finished_at = now()
      WHERE id = $1 AND status = 'ingesting' RETURNING remediation_id::text`,
    [scanId, outcome.status, outcome.error ? JSON.stringify(outcome.error) : null])
  if (!r.rows[0]) return
  // Toujours « verifying » : le module n'a rien rendu d'exploitable (erreur, sortie invalide, diff refusé par le runner).
  const code = (outcome.error as { code?: string } | null)?.code
  const reason: Verification['reason'] = outcome.status === 'error' || code ? 'module-failed' : 'output-invalid'
  await db.query(
    `UPDATE remediations SET state = CASE WHEN $3 = 'E_PATCH_APPLY' OR $3 = 'E_PATCH_INVALID' THEN 'rejected' ELSE 'error' END,
            verification = jsonb_build_object('verified', false, 'reason', $2::text, 'verify_scan_id', $1::text, 'code', $3::text),
            error = left(COALESCE($3, $2), 1000), updated_at = now()
      WHERE verify_scan_id = $1 AND state = 'verifying'`, [scanId, reason, code ?? null])
}
