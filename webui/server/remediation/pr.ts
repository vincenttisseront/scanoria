// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 45 (0.9, chantier C) : openRemediationPr(db, remediationId).
// PR BROUILLON d'un correctif IA VÉRIFIÉ (I4), une par résultat :
// - seulement si verified_at est posé et que le diff gardé est bien celui qui
//   a été vérifié (diff_sha256) ;
// - le fichier de la branche par défaut doit être identique à celui du commit
//   vérifié : la PR porte alors exactement le diff vérifié, sinon rien n'est
//   ouvert (« fichier modifié depuis la vérification ») ;
// - étiquette « proposé par IA », modèle et empreinte dans la description,
//   texte passé par sanitizeForForge (forges/remediation.ts) ;
// - aucune fusion : l'écrivain de remédiation n'en expose aucune.

import { notifyRemediationOpened } from './notify'
import type { Queryable } from '../utils/db'
import { codeBlock, escapeInline, inertPlainText } from '../forges/sanitize'
import { statusDescription } from '../forges/client'
import { AI_LABEL, remediationWriter, type RemediationWriter } from '../forges/remediation'
import { applyText, checkDiff, CI_RE, diffSha256, MAX_FILE_BYTES } from './diff'
import { projectRemediationAccess, trimSlashes } from './renovate'
import { consoleUrl } from '../forges/context'

export const FIX_BRANCH_PREFIX = 'scanoria/fix-'

export type OpenPrErrorCode = 'E_REMEDIATION_NOT_FOUND' | 'E_REMEDIATION_NOT_VERIFIED' | 'E_REMEDIATION_FORGE' | 'E_REMEDIATION_STALE' | 'E_REMEDIATION_OPEN'

export class OpenPrError extends Error {
  constructor(readonly code: OpenPrErrorCode, message?: string) {
    super(message ?? code)
  }
}

interface Row {
  id: string
  project_id: string
  state: string
  diff: string | null
  diff_sha256: string | null
  verified_at: Date | null
  pr_external_id: string | null
  verification: Record<string, unknown> | null
  commit_sha: string | null
  rule_id: string
  title: string
  severity: string
  path: string | null
  start_line: number | null
  tool: string
  model: string | null
  model_digest: string | null
  summary: string | null
  confidence: string | null
}

export interface OpenPrDeps {
  writer?: (projectId: string) => Promise<{ writer: RemediationWriter, repo: string, baseBranch: string } | null>
  consoleUrl?: string | null
}

/** Description de la PR (Markdown, neutralisée ensuite par l'écrivain). */
export function fixPrBody(r: Pick<Row, 'rule_id' | 'title' | 'severity' | 'path' | 'start_line' | 'tool' | 'model' | 'model_digest' | 'summary' | 'confidence' | 'diff'> & { verifyScanId: string | null, commit: string, locale: 'fr' | 'en', link: string | null }): string {
  const fr = r.locale === 'fr'
  const where = `${escapeInline(r.path ?? '-', 300)}${r.start_line ? `:${r.start_line}` : ''}`
  const model = `${escapeInline(r.model ?? '-', 120)} (${escapeInline((r.model_digest ?? '-').slice(0, 80), 80)})`
  const lines = fr
    ? [
        `**Proposé par IA** : correctif vérifié par l'appliance, à relire. Cette PR est un brouillon et n'est jamais fusionnée par l'appliance.`,
        '',
        `- Résultat : ${escapeInline(r.title, 200)} (${escapeInline(r.tool, 40)} ${escapeInline(r.rule_id, 120)}, gravité ${escapeInline(r.severity, 10)})`,
        `- Emplacement : ${where}`,
        `- Modèle : ${model}`,
        `- Vérification : ${escapeInline(r.tool, 40)} rejoué sur le code corrigé (commit ${r.commit.slice(0, 12)}) ; le résultat a disparu et aucun nouveau résultat n'est apparu dans les fichiers modifiés.`,
        ...(r.confidence ? [`- Confiance annoncée par le modèle : ${escapeInline(r.confidence, 10)}`] : []),
        ...(r.link ? [`- Détail dans la console : [remédiation](${r.link})`] : []),
      ]
    : [
        `**Proposed by AI**: fix verified by the appliance, to review. This pull request is a draft and is never merged by the appliance.`,
        '',
        `- Finding: ${escapeInline(r.title, 200)} (${escapeInline(r.tool, 40)} ${escapeInline(r.rule_id, 120)}, severity ${escapeInline(r.severity, 10)})`,
        `- Location: ${where}`,
        `- Model: ${model}`,
        `- Verification: ${escapeInline(r.tool, 40)} replayed on the fixed code (commit ${r.commit.slice(0, 12)}); the finding is gone and no new finding appeared in the changed files.`,
        ...(r.confidence ? [`- Confidence stated by the model: ${escapeInline(r.confidence, 10)}`] : []),
        ...(r.link ? [`- Details in the console: [remediation](${r.link})`] : []),
      ]
  if (r.path && CI_RE.test(r.path)) {
    lines.push('', fr
      ? '**Attention** : ce correctif modifie un fichier de CI. Relisez le diff avant d\'approuver toute exécution de la CI sur cette PR.'
      : '**Warning**: this fix changes a CI file. Review the diff before approving any CI run on this pull request.')
  }
  if (r.summary) lines.push('', escapeInline(r.summary, 600))
  lines.push('', codeBlock(r.diff ?? '', 'diff'))
  return lines.join('\n')
}

async function load(db: Queryable, id: string): Promise<Row | null> {
  const r = await db.query<Row>(
    `SELECT r.id::text, r.project_id::text, r.state, r.diff, r.diff_sha256, r.verified_at, r.pr_external_id, r.verification,
            s.commit_sha, f.rule_id, f.title, f.severity, f.path, f.start_line, f.tool,
            t.model, t.model_digest, t.output ->> 'summary' AS summary, t.output ->> 'confidence' AS confidence
       FROM remediations r
       JOIN findings f ON f.id = r.finding_id
       LEFT JOIN scans s ON s.id = r.source_scan_id
       LEFT JOIN ai_tasks t ON t.id = r.ai_task_id
      WHERE r.id = $1 AND r.source = 'ai-fix'`, [id])
  return r.rows[0] ?? null
}

async function locale(db: Queryable): Promise<'fr' | 'en'> {
  const s = await db.query<{ value: unknown }>(`SELECT value FROM appliance_settings WHERE key = 'ui.default_locale'`)
  return s.rows[0]?.value === 'en' ? 'en' : 'fr'
}

/** Contrat 45 : ouvre la PR brouillon d'un correctif vérifié ; rend son URL (ou null si la forge n'en donne pas). */
export async function openRemediationPr(db: Queryable, remediationId: string, deps: OpenPrDeps = {}): Promise<{ number: number, url: string | null }> {
  const r = await load(db, remediationId)
  if (!r) throw new OpenPrError('E_REMEDIATION_NOT_FOUND')
  if (r.pr_external_id) throw new OpenPrError('E_REMEDIATION_OPEN')
  if (r.state !== 'verified' || !r.verified_at || !r.diff || !r.path || !r.commit_sha || r.verification?.verified !== true
    || diffSha256(r.diff) !== r.diff_sha256) throw new OpenPrError('E_REMEDIATION_NOT_VERIFIED')
  const files = checkDiff(r.diff, r.path)
  const ctx = deps.writer
    ? await deps.writer(r.project_id)
    : await projectRemediationAccess(db, r.project_id).then(a => a && { writer: remediationWriter(a.access, { consoleUrl: deps.consoleUrl ?? null }), repo: a.repository, baseBranch: a.baseBranch })
  if (!ctx) throw new OpenPrError('E_REMEDIATION_FORGE')
  const { writer, repo, baseBranch } = ctx
  // Le diff vérifié s'applique au commit analysé ; il n'est publié que si la branche par défaut a le même fichier.
  const head = await writer.branchHead(repo, baseBranch)
  const changes = []
  for (const f of files) {
    const atCommit = await writer.readFile(repo, r.commit_sha, f.path, MAX_FILE_BYTES)
    const atHead = await writer.readFile(repo, head, f.path, MAX_FILE_BYTES)
    if (!atCommit || !atHead || atCommit.content !== atHead.content) {
      await db.query(`UPDATE remediations SET state = 'error', error = 'E_REMEDIATION_STALE: file changed since verification', updated_at = now() WHERE id = $1 AND state = 'verified'`, [r.id])
      throw new OpenPrError('E_REMEDIATION_STALE')
    }
    changes.push({ path: f.path, content: applyText(atHead.content, f.hunks), sha: atHead.sha })
  }
  const branch = `${FIX_BRANCH_PREFIX}${r.id.slice(0, 8)}`
  const lang = await locale(db)
  const url = deps.consoleUrl !== undefined ? deps.consoleUrl : await consoleUrl()
  const title = lang === 'fr' ? `fix: ${r.title} (proposé par IA)` : `fix: ${r.title} (proposed by AI)`
  await writer.commitFiles(repo, baseBranch, branch, statusDescription(inertPlainText(title)), changes)
  const pr = await writer.openDraftPullRequest(repo, {
    head: branch,
    base: baseBranch,
    title,
    body: fixPrBody({ ...r, verifyScanId: (r.verification?.verify_scan_id as string | undefined) ?? null, commit: r.commit_sha, locale: lang,
      link: url ? `${trimSlashes(url)}/projects/${r.project_id}?remediation=${r.id}` : null }),
    labels: [AI_LABEL],
  })
  await db.query(
    `UPDATE remediations SET state = 'open', branch = $2, pr_external_id = $3, pr_url = $4, error = NULL, updated_at = now()
      WHERE id = $1 AND state = 'verified'`, [r.id, branch, String(pr.number), pr.url])
  await notifyRemediationOpened(db, r.id)
  return pr
}
