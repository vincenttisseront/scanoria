// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 47 (0.9, I21) : contexte de l'assistant « Demander à Scanoria ».
// buildAssistantContext rend des extraits numérotés, chacun avec sa citation
// (lien de la console), limités :
// - aux droits de la personne : seulement ce qu'un « viewer » voit déjà dans
//   la console (projets, analyses, résultats, documentation) ; jamais les
//   journaux de modules, l'audit, les réglages ni les secrets de la console ;
// - au cloisonnement du § 3.5 : en contexte projet, analyse ou résultat, les
//   données de CE projet seulement ; en mode global, des métadonnées
//   seulement (règle, gravité, chemin, composant, comptes), jamais de code ;
// - aux projets actifs qui acceptent l'IA : rien d'un projet « aucun envoi à
//   l'IA » (pas même son nom), rien d'un projet archivé.
// Les textes sont masqués (secrets réduits à leur forme). Lecture seule :
// aucune écriture, aucun outil.

import type { Queryable } from '../utils/db'
import { hasRole, type Role } from '#shared/schemas'
import { findingInput, UUID_RE } from '../ai/task-kit'
import { redactText } from '../ai/redact'
import { MAX_SOURCE_TEXT, type AssistantContextType, type Source } from '../ai/tasks/assistant'
import { docIndex, docUrl, searchDocs, type DocIndex } from './docs'

export interface AssistantUser {
  id: number
  role: Role
}

export interface AssistantRequest {
  contextType: AssistantContextType
  contextId: string | null
  question: string
}

export type AssistantContext
  = | {
    ok: true
    /** Projet du contexte (cloisonnement) ; null en mode global ou documentation. */
    projectId: string | null
    sources: Source[]
    docCandidates: Source[]
    docsMode: 'lexical' | 'none'
  }
  | { ok: false, reason: 'not-found' | 'opt-out' | 'archived' | 'forbidden' }

const OPEN = `('new', 'confirmed')`
const SEV_ORDER = `CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`
const VULN_RE = /\b(?:CVE-\d{4}-\d{4,9}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|MAL-\d{4}-\d{1,9}|[A-Z]{2,10}-\d{4}-[0-9A-Za-z-]{1,40})\b/gi
const LIMITS = { findings: 12, scanFindings: 15, matched: 5, globalFindings: 15, projects: 40, docs: 12, docsOther: 8 } as const

interface ProjectRow { id: string, slug: string, name: string, ai_opt_out: boolean, archived_at: Date | null, default_branch: string | null, spdx_license: string | null }

const clip = (s: string, max = MAX_SOURCE_TEXT) => (s.length > max ? `${s.slice(0, max - 1)}…` : s)
const mask = (s: string) => redactText(s).text

/** Identifiants d'avis cités dans la question (CVE, GHSA, MAL…), en majuscules. */
export function vulnIdsIn(question: string): string[] {
  return [...new Set((question.match(VULN_RE) ?? []).map(v => v.toUpperCase()))].slice(0, 5)
}

function findingLine(f: Record<string, unknown>, opts: { metadataOnly: boolean }): string {
  const i = findingInput(f)
  const pkg = i.package?.name ? `${i.package.ecosystem ?? ''} ${i.package.name} ${i.package.version ?? ''}${i.package.fixed?.length ? ` (fixed: ${i.package.fixed.join(', ')})` : ''}`.trim() : null
  const parts = [
    `tool: ${i.tool}`, `rule: ${i.rule_id}`, `category: ${i.category}`, `severity: ${i.severity}`,
    `status: ${String(f.status)}`,
    i.path ? `path: ${i.path}${i.start_line ? `:${i.start_line}` : ''}` : null,
    i.cwe.length ? `cwe: ${i.cwe.join(', ')}` : null,
    i.vuln_ids.length ? `advisories: ${i.vuln_ids.join(', ')}` : null,
    pkg ? `component: ${pkg}` : null,
    i.malicious ? 'malicious package: yes' : null,
    i.secret_type ? `secret type: ${i.secret_type} (value never stored)` : null,
    typeof f.project_slug === 'string' ? `project: ${f.project_slug}` : null,
  ].filter(Boolean)
  if (opts.metadataOnly) return parts.join(' | ')
  return [parts.join(' | '), i.title ? `title: ${i.title}` : null, i.message ? `message: ${i.message}` : null, i.snippet ? `snippet:\n${i.snippet}` : null]
    .filter(Boolean).join('\n')
}

function findingSource(f: Record<string, unknown>, metadataOnly: boolean): Omit<Source, 'n'> {
  const label = metadataOnly
    ? `${String(f.severity)} ${String(f.tool)} ${String(f.rule_id)}`
    : `${String(f.severity)} ${mask(String(f.title))}`
  return {
    kind: 'finding',
    ref: String(f.id),
    label: clip(label, 200),
    url: `/findings?finding=${String(f.id)}`,
    text: clip(mask(findingLine(f, { metadataOnly }))),
  }
}

const FINDING_COLS = `f.id, f.tool, f.rule_id, f.category, f.severity, f.native_severity, f.title, f.message, f.path, f.start_line, f.end_line,
  f.cwe, f.vuln_ids, f.package, f.malicious, f.secret_type, f.snippet, f.status`

async function projectSource(db: Queryable, p: ProjectRow): Promise<Omit<Source, 'n'>> {
  const [counts, scans] = await Promise.all([
    db.query<{ severity: string, n: string }>(
      `SELECT f.severity, count(*) AS n FROM findings f WHERE f.project_id = $1 AND f.status IN ${OPEN} GROUP BY 1 ORDER BY 1`, [p.id]),
    db.query<{ id: string, number: number, ref: string | null, status: string, verdict: string | null, queued_at: Date }>(
      `SELECT id, number, ref, status, verdict, queued_at FROM scans WHERE project_id = $1 AND trigger <> 'local' ORDER BY number DESC LIMIT 5`, [p.id]),
  ])
  const lines = [
    `project: ${p.name} (${p.slug})`,
    p.default_branch ? `default branch: ${p.default_branch}` : null,
    p.spdx_license ? `licence: ${p.spdx_license}` : null,
    `open findings by severity: ${counts.rows.map(r => `${r.severity} ${r.n}`).join(', ') || 'none'}`,
    `latest analyses: ${scans.rows.map(s => `#${s.number} ${s.ref ?? '-'} ${s.status}${s.verdict ? ` verdict ${s.verdict}` : ''} ${s.queued_at.toISOString().slice(0, 10)}`).join('; ') || 'none'}`,
  ]
  return { kind: 'project', ref: p.id, label: clip(mask(p.name), 200) || p.slug, url: `/projects/${p.id}`, text: clip(mask(lines.filter(Boolean).join('\n'))) }
}

interface ScanRow { id: string, project_id: string, number: number, ref: string | null, commit_sha: string | null, status: string, verdict: string | null, verdict_details: unknown, error: string | null, queued_at: Date }

function scanSource(s: ScanRow): Omit<Source, 'n'> {
  const d = (s.verdict_details ?? {}) as { counts?: Record<string, number>, reasons?: { code: string, blocking: boolean, count: number, severity: string | null, module: string | null }[], exceptions_applied?: unknown[] }
  const lines = [
    `analysis #${s.number} on ${s.ref ?? '-'}${s.commit_sha ? ` (commit ${s.commit_sha.slice(0, 12)})` : ''}, ${s.queued_at.toISOString().slice(0, 10)}`,
    `status: ${s.status}${s.verdict ? `, verdict: ${s.verdict}` : ''}${s.error ? `, error: ${s.error}` : ''}`,
    d.counts ? `new findings by severity: ${Object.entries(d.counts).map(([k, v]) => `${k} ${v}`).join(', ')}` : null,
    d.reasons?.length ? `gate reasons: ${d.reasons.map(r => `${r.code}${r.blocking ? ' (blocking)' : ''} ×${r.count}${r.module ? ` [${r.module}]` : ''}`).join('; ')}` : null,
    d.exceptions_applied?.length ? `exceptions applied: ${d.exceptions_applied.length}` : null,
  ]
  return { kind: 'scan', ref: s.id, label: `#${s.number}`, url: `/scans/${s.id}`, text: clip(mask(lines.filter(Boolean).join('\n'))) }
}

async function loadProject(db: Queryable, id: string): Promise<ProjectRow | null> {
  const { rows } = await db.query<ProjectRow>(
    'SELECT id, slug, name, ai_opt_out, archived_at, default_branch, spdx_license FROM projects WHERE id = $1', [id])
  return rows[0] ?? null
}

function projectRefusal(p: ProjectRow | null): AssistantContext | null {
  if (!p) return { ok: false, reason: 'not-found' }
  if (p.ai_opt_out) return { ok: false, reason: 'opt-out' }
  if (p.archived_at) return { ok: false, reason: 'archived' }
  return null
}

/** Résultats du projet qui portent un avis cité dans la question. */
async function matchedFindings(db: Queryable, projectId: string, ids: string[], exclude: Set<string>): Promise<Record<string, unknown>[]> {
  if (!ids.length) return []
  const { rows } = await db.query<Record<string, unknown>>(
    `SELECT ${FINDING_COLS} FROM findings f WHERE f.project_id = $1 AND EXISTS (SELECT 1 FROM unnest(f.vuln_ids) v WHERE upper(v) = ANY($2::text[]))
      ORDER BY ${SEV_ORDER}, f.id LIMIT $3`, [projectId, ids, LIMITS.matched + exclude.size])
  return rows.filter(r => !exclude.has(String(r.id))).slice(0, LIMITS.matched)
}

async function projectScope(db: Queryable, req: AssistantRequest, ids: string[]): Promise<{ projectId: string, sources: Omit<Source, 'n'>[] } | AssistantContext> {
  const id = req.contextId ?? ''
  if (!UUID_RE.test(id)) return { ok: false, reason: 'not-found' }
  const sources: Omit<Source, 'n'>[] = []
  let project: ProjectRow | null
  let findings: Record<string, unknown>[]
  if (req.contextType === 'project') {
    project = await loadProject(db, id)
    const refused = projectRefusal(project)
    if (refused) return refused
    sources.push(await projectSource(db, project!))
    findings = (await db.query<Record<string, unknown>>(
      `SELECT ${FINDING_COLS} FROM findings f WHERE f.project_id = $1 AND f.status IN ${OPEN}
        ORDER BY ${SEV_ORDER}, f.updated_at DESC, f.id LIMIT $2`, [id, LIMITS.findings])).rows
  }
  else if (req.contextType === 'scan') {
    const scan = (await db.query<ScanRow>(
      `SELECT id, project_id, number, ref, commit_sha, status, verdict, verdict_details, error, queued_at FROM scans WHERE id = $1`, [id])).rows[0]
    project = scan ? await loadProject(db, scan.project_id) : null
    const refused = projectRefusal(project)
    if (refused) return refused
    sources.push(scanSource(scan!), await projectSource(db, project!))
    findings = (await db.query<Record<string, unknown>>(
      `SELECT ${FINDING_COLS}, sf.is_new FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
        WHERE sf.scan_id = $1 AND f.project_id = $2 ORDER BY sf.is_new DESC, ${SEV_ORDER}, f.id LIMIT $3`, [id, project!.id, LIMITS.scanFindings])).rows
  }
  else {
    const f = (await db.query<Record<string, unknown> & { project_id: string }>(
      `SELECT ${FINDING_COLS}, f.project_id FROM findings f WHERE f.id = $1`, [id])).rows[0]
    project = f ? await loadProject(db, f.project_id) : null
    const refused = projectRefusal(project)
    if (refused) return refused
    sources.push(findingSource(f!, false), await projectSource(db, project!))
    // Résultats ouverts de la même règle dans ce projet : souvent la même cause.
    findings = (await db.query<Record<string, unknown>>(
      `SELECT ${FINDING_COLS} FROM findings f WHERE f.project_id = $1 AND f.tool = $2 AND f.rule_id = $3 AND f.id <> $4
          AND f.status IN ${OPEN} ORDER BY ${SEV_ORDER}, f.id LIMIT 3`, [project!.id, f!.tool, f!.rule_id, id])).rows
  }
  const seen = new Set<string>(req.contextType === 'finding' ? [id] : [])
  for (const f of findings) seen.add(String(f.id))
  const extra = await matchedFindings(db, project!.id, ids, seen)
  // Les résultats cités dans la question passent avant les autres.
  for (const f of [...extra, ...findings]) sources.push(findingSource(f, false))
  return { projectId: project!.id, sources }
}

async function globalScope(db: Queryable, ids: string[]): Promise<Omit<Source, 'n'>[]> {
  const projects = await db.query<{ id: string, slug: string, open: string, critical: string, high: string, verdict: string | null }>(
    `SELECT p.id, p.slug,
            count(f.id) FILTER (WHERE f.status IN ${OPEN}) AS open,
            count(f.id) FILTER (WHERE f.status IN ${OPEN} AND f.severity = 'critical') AS critical,
            count(f.id) FILTER (WHERE f.status IN ${OPEN} AND f.severity = 'high') AS high,
            (SELECT s.verdict FROM scans s WHERE s.project_id = p.id AND s.verdict IS NOT NULL ORDER BY (s.trigger = 'dast'), s.number DESC LIMIT 1) AS verdict
       FROM projects p LEFT JOIN findings f ON f.project_id = p.id
      WHERE p.archived_at IS NULL AND NOT p.ai_opt_out
      GROUP BY p.id, p.slug ORDER BY p.slug LIMIT $1`, [LIMITS.projects])
  const sources: Omit<Source, 'n'>[] = [{
    kind: 'overview',
    ref: 'projects',
    label: 'projects',
    url: '/projects',
    text: clip(projects.rows.map(p => `${p.slug}: open ${p.open} (critical ${p.critical}, high ${p.high}), last verdict ${p.verdict ?? 'none'}`).join('\n') || 'no project'),
  }]
  const allowed = `p.archived_at IS NULL AND NOT p.ai_opt_out`
  const matched = ids.length
    ? (await db.query<Record<string, unknown>>(
        `SELECT ${FINDING_COLS}, p.slug AS project_slug FROM findings f JOIN projects p ON p.id = f.project_id
          WHERE ${allowed} AND EXISTS (SELECT 1 FROM unnest(f.vuln_ids) v WHERE upper(v) = ANY($1::text[])) ORDER BY ${SEV_ORDER}, f.id LIMIT 10`, [ids])).rows
    : []
  const top = (await db.query<Record<string, unknown>>(
    `SELECT ${FINDING_COLS}, p.slug AS project_slug FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE ${allowed} AND f.status IN ${OPEN} AND f.severity IN ('critical', 'high')
      ORDER BY ${SEV_ORDER}, f.updated_at DESC, f.id LIMIT $1`, [LIMITS.globalFindings])).rows
  const seen = new Set<string>()
  for (const f of [...matched, ...top]) {
    if (seen.has(String(f.id))) continue
    seen.add(String(f.id))
    // Métadonnées seulement : ni titre, ni message, ni extrait (cloisonnement, § 3.5).
    sources.push(findingSource(f, true))
  }
  return sources
}

/** Sections de documentation candidates (recherche lexicale hors ligne). */
export function docCandidates(index: DocIndex, question: string, contextType: AssistantContextType): Omit<Source, 'n'>[] {
  return searchDocs(index, question, contextType === 'docs' ? LIMITS.docs : LIMITS.docsOther).map(s => ({
    kind: 'doc' as const,
    ref: `${s.file}#${s.anchor}`,
    label: clip(`${s.file} › ${s.heading}`, 200),
    url: docUrl(s),
    text: clip(mask(s.text)),
  }))
}

const number = (list: Omit<Source, 'n'>[]): Source[] => list.slice(0, 30).map((s, i) => ({ ...s, n: i + 1 }))

/**
 * Contexte d'une question (contrat 47). Rien n'est écrit. Les refus : objet
 * absent (not-found, aussi pour un identifiant mal formé), projet « aucun
 * envoi à l'IA » (opt-out), projet archivé (archived), rôle insuffisant.
 */
export async function buildAssistantContext(db: Queryable, user: AssistantUser, req: AssistantRequest, index: DocIndex = docIndex()): Promise<AssistantContext> {
  if (!hasRole(user.role, 'viewer')) return { ok: false, reason: 'forbidden' }
  const ids = vulnIdsIn(req.question)
  let projectId: string | null = null
  let sources: Omit<Source, 'n'>[] = []
  if (req.contextType === 'project' || req.contextType === 'scan' || req.contextType === 'finding') {
    const scoped = await projectScope(db, req, ids)
    if ('ok' in scoped) return scoped
    projectId = scoped.projectId
    sources = scoped.sources
  }
  else if (req.contextType === 'global') {
    sources = await globalScope(db, ids)
  }
  const docs = docCandidates(index, req.question, req.contextType)
  return { ok: true, projectId, sources: number(sources), docCandidates: number(docs), docsMode: docs.length ? 'lexical' : 'none' }
}
