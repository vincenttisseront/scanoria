// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.15 : analyse du code local, pas encore poussé. Un client MCP demande un
// ticket d'envoi (à usage unique, court), envoie une archive sur
// PUT /mcp/upload, et l'analyse « local » qui suit reste isolée, comme un
// essai de version (contrat 25) :
// - résultats dans local_findings, jamais dans findings ; ni verdict, ni
//   statut de commit, ni notification, ni ticket, ni IA, ni cache ;
// - seuls les scanners sans aucun réseau (scan.network « none ») sont lancés :
//   rien du code envoyé ne sort de l'appliance ;
// - archive supprimée à la fin de l'analyse, résultats purgés après 7 jours ;
// - résultats lisibles par MCP par la seule personne qui a envoyé le code.

import { createHash, randomBytes } from 'node:crypto'
import { CATEGORIES, SCAN_PRIORITY, SEVERITY_RANK } from '#shared/analysis'
import { readOutput } from '../findings/ingest'
import { readModuleHints } from '../findings/manifest'
import { parseCycloneDx, parseSarif, type ParsedFinding } from '../findings/parse'
import { resolveSeverities } from '../findings/severity'
import { removeUpload } from '../projects/uploads'
import type { Queryable } from '../utils/db'
import type { PlanCatalogEntry } from './plan'

/** Hors SCAN_TRIGGERS, comme trial ou verify : jamais demandé par l'API de la console. */
export const LOCAL_TRIGGER = 'local'
/** « ref » affichée d'une analyse locale : aucune référence du dépôt. */
export const LOCAL_REF = 'local'
export const LOCAL_MAX_BYTES = 100 * 1024 * 1024
export const LOCAL_TICKET_TTL_S = 900
/** Tickets non utilisés par jeton : au-delà, E_QUOTA. */
export const LOCAL_TICKETS_OPEN_MAX = 5
export const LOCAL_MAX_FINDINGS = 2000
export const LOCAL_RESULTS_DAYS = 7
export const LOCAL_TICKET_RE = /^scu_[A-Za-z0-9_-]{43}$/

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

/** Un module peut recevoir du code non poussé : scanner sans aucun réseau, qui rend des résultats. */
export function isolatedModule(catalog: Map<string, PlanCatalogEntry>, m: { id: string, version: string }): boolean {
  const e = catalog.get(`${m.id}@${m.version}`)
  return !!e && e.type === 'scanner' && e.scan?.network === 'none' && e.outputs.length > 0
}

export async function isLocalScan(db: Queryable, scanId: string): Promise<boolean> {
  const r = await db.query('SELECT 1 FROM scans WHERE id = $1 AND trigger = $2', [scanId, LOCAL_TRIGGER])
  return r.rows.length > 0
}

// ----------------------------------------------------------------- tickets

export async function openTickets(db: Queryable, tokenId: string): Promise<number> {
  const r = await db.query<{ n: number }>(
    'SELECT count(*)::int AS n FROM local_upload_tickets WHERE token_id = $1 AND used_at IS NULL AND expires_at > now()', [tokenId])
  return r.rows[0]?.n ?? 0
}

export async function createTicket(db: Queryable, input: { projectId: string, tokenId: string }): Promise<{ secret: string, expiresAt: string }> {
  const secret = `scu_${randomBytes(32).toString('base64url')}`
  const r = await db.query<{ expires_at: Date }>(
    `INSERT INTO local_upload_tickets (secret_sha256, project_id, token_id, expires_at)
     VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING expires_at`,
    [sha256(secret), input.projectId, input.tokenId, LOCAL_TICKET_TTL_S])
  return { secret, expiresAt: r.rows[0]!.expires_at.toISOString() }
}

/**
 * Commande à lancer à la racine du dépôt : fichiers suivis et nouveaux, sans
 * ceux que .gitignore écarte (dépendances, fichiers .env), puis envoi.
 */
export function uploadCommand(secret: string, url: string): string {
  return `f=$(mktemp) && git ls-files -z --cached --others --exclude-standard | tar --null -T - -czf "$f" && curl --fail-with-body -sS -H 'Authorization: Upload ${secret}' --upload-file "$f" '${url}'; rm -f "$f"`
}

/** Consomme un ticket valide (une seule fois, même en concurrence) ; null sinon. */
export async function redeemTicket(db: Queryable, secret: string): Promise<{ projectId: string, tokenId: string } | null> {
  if (!LOCAL_TICKET_RE.test(secret)) return null
  const r = await db.query<{ project_id: string, token_id: string }>(
    `UPDATE local_upload_tickets SET used_at = now()
      WHERE secret_sha256 = $1 AND used_at IS NULL AND expires_at > now()
      RETURNING project_id::text, token_id::text`, [sha256(secret)])
  return r.rows[0] ? { projectId: r.rows[0].project_id, tokenId: r.rows[0].token_id } : null
}

// ----------------------------------------------------------------- analyse

/** Met en file l'analyse d'une archive reçue. Jamais fusionnée, jamais de DAST, profil et gate du projet. */
export async function enqueueLocalScan(db: Queryable, input: { projectId: string, uploadId: string, requestedBy: number }): Promise<{ scanId: string, number: number }> {
  // Numéro pris dans la même requête ; un doublon concurrent est refusé par l'unicité et réessayé.
  for (let attempt = 0; ; attempt++) {
    try {
      const r = await db.query<{ id: string, number: number }>(
        `INSERT INTO scans (project_id, number, trigger, priority, ref, upload_id, profile_id, gate_id, requested_by)
         SELECT p.id, (SELECT COALESCE(max(number), 0) + 1 FROM scans WHERE project_id = p.id),
                $2, $3, $4, $5, p.profile_id, p.gate_id, $6
           FROM projects p WHERE p.id = $1 AND p.archived_at IS NULL AND NOT p.ai_opt_out
         RETURNING id, number`,
        [input.projectId, LOCAL_TRIGGER, SCAN_PRIORITY.manual, LOCAL_REF, input.uploadId, input.requestedBy])
      if (!r.rows[0]) throw Object.assign(new Error('project not found'), { code: 'E_SCAN_PROJECT_NOT_FOUND' })
      return { scanId: r.rows[0].id, number: r.rows[0].number }
    }
    catch (e) {
      if ((e as { code?: unknown }).code !== '23505' || attempt >= 4) throw e
    }
  }
}

/** Sorties d'un module d'une analyse locale : lues comme à l'ingestion, rangées à part. */
export async function recordLocalModule(db: Queryable, input: { scanId: string, moduleId: string, resultDir: string, outputs: Record<string, string> }): Promise<number> {
  const s = await db.query<{ module_version: string | null }>(
    `SELECT sm.module_version FROM scans s
       LEFT JOIN scan_modules sm ON sm.scan_id = s.id AND sm.module_id = $2 WHERE s.id = $1 AND s.trigger = $3`,
    [input.scanId, input.moduleId, LOCAL_TRIGGER])
  if (!s.rows[0]) throw new Error('not a local scan')
  const hints = await readModuleHints(input.moduleId, s.rows[0].module_version)
  const ctx = { moduleId: input.moduleId, moduleCategories: hints.categories.filter(c => (CATEGORIES as readonly string[]).includes(c)) }
  const found = new Map<string, ParsedFinding>()
  for (const kind of ['sarif', 'cyclonedx'] as const) {
    const rel = input.outputs[kind]
    if (!rel) continue
    const { doc, error } = await readOutput(input.resultDir, rel)
    if (error) throw new Error(`output ${kind}: ${error.code}`)
    const out = kind === 'sarif' ? parseSarif(doc, ctx) : parseCycloneDx(doc, ctx)
    if (out.issues.some(i => i.code === 'invalid-document')) throw new Error(`output ${kind}: invalid`)
    for (const f of out.findings) found.set(f.fingerprint, f)
  }
  const all = [...found.values()]
  const severities = await resolveSeverities(db, input.moduleId, all.map(f => f.nativeSeverity), hints.severityMap)
  const rank = SEVERITY_RANK as Record<string, number>
  const rows = all.map((f) => {
    const sev = severities.get(f.nativeSeverity) ?? 'medium'
    return {
      fingerprint: f.fingerprint, tool: f.tool, rule_id: f.ruleId, category: f.category,
      severity: f.severityCap && (rank[sev] ?? 0) > rank[f.severityCap]! ? f.severityCap : sev,
      title: f.title, message: f.message, path: f.path, start_line: f.startLine, end_line: f.endLine, snippet: f.snippet,
      cwe: f.cwe, vuln_ids: f.vulnIds, package: f.package, malicious: f.malicious, secret_type: f.secretType,
      suppressed: f.suppressed ?? false,
    }
    // Les plus graves d'abord : la borne écarte les moindres.
  }).sort((a, b) => (rank[b.severity] ?? 0) - (rank[a.severity] ?? 0))
  const have = await db.query<{ n: number }>('SELECT count(*)::int AS n FROM local_findings WHERE scan_id = $1', [input.scanId])
  const room = Math.max(0, LOCAL_MAX_FINDINGS - (have.rows[0]?.n ?? 0))
  await db.query(
    `INSERT INTO local_findings (scan_id, module_id, fingerprint, tool, rule_id, category, severity, title, message, path,
                                 start_line, end_line, snippet, cwe, vuln_ids, package, malicious, secret_type, suppressed)
     SELECT $1, $2, x.fingerprint, x.tool, x.rule_id, x.category, x.severity, x.title, x.message, x.path,
            x.start_line, x.end_line, x.snippet, x.cwe, x.vuln_ids, x.package, x.malicious, x.secret_type, x.suppressed
       FROM jsonb_to_recordset($3::jsonb) AS x(fingerprint text, tool text, rule_id text, category text, severity text,
            title text, message text, path text, start_line integer, end_line integer, snippet text,
            cwe text[], vuln_ids text[], package jsonb, malicious boolean, secret_type text, suppressed boolean)
     ON CONFLICT (scan_id, fingerprint) DO NOTHING`,
    [input.scanId, input.moduleId, JSON.stringify(rows.slice(0, room))])
  return found.size
}

/** Fin d'une analyse locale : statut seul, jamais de verdict ; l'archive est supprimée. */
export async function concludeLocal(db: Queryable, scanId: string, outcome: { status: 'done' | 'error', error: unknown }): Promise<void> {
  const r = await db.query<{ upload_id: string | null }>(
    `UPDATE scans SET status = $2, verdict = NULL, verdict_details = NULL, error = $3, finished_at = now()
      WHERE id = $1 AND status = 'ingesting' AND trigger = $4 RETURNING upload_id::text`,
    [scanId, outcome.status, outcome.error ? JSON.stringify(outcome.error) : null, LOCAL_TRIGGER])
  if (r.rows[0]) await removeUpload(r.rows[0].upload_id)
}

/** Résultats au-delà de leur durée de garde et tickets échus. */
export async function purgeLocal(db: Queryable): Promise<void> {
  await db.query(
    `DELETE FROM local_findings f USING scans s
      WHERE s.id = f.scan_id AND s.queued_at < now() - make_interval(days => $1)`, [LOCAL_RESULTS_DAYS])
  await db.query(`DELETE FROM local_upload_tickets WHERE expires_at < now() - interval '1 day'`)
}
