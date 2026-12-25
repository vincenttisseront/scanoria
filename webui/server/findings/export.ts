// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Export de la vue des résultats (§ 6.3) : mêmes filtres que la liste, y
// compris la vue consolidée (F16, un problème par ligne avec les outils qui
// le confirment) et le filtre par analyse. Formats : CSV (tableur), JSON et
// SARIF 2.1.0 fusionné (un « run » par outil). Jamais la valeur d'un secret
// (§ 6.3) : elle n'est pas en base.

import type { Queryable } from '../utils/db'
import { sarifDocument, type SarifRow } from '../release/artifacts'
import type { FindingView, MaskedCounts } from './todo-view'
import { listFindings, type FindingFilter, type FindingRow } from './triage'
import type { DataFlowStep } from './parse'

/** Plafond d'un export : au-delà, le fichier le signale (truncated). */
export const MAX_EXPORT_ROWS = 20_000

export const EXPORT_FORMATS = ['csv', 'json', 'sarif'] as const
export type ExportFormat = (typeof EXPORT_FORMATS)[number]

export interface ExportScan {
  id: string
  number: number
  project_slug: string
  project_name: string
}

export interface FindingsExport {
  items: FindingRow[]
  total: number
  truncated: boolean
  /** 1.1.26 : résultats de tests masqués (non exportés) sous les mêmes filtres. */
  tests_hidden?: number
  /** 1.4.9 : résultats masqués de la vue « À corriger » (non exportés), par raison. */
  masked?: MaskedCounts
  /** 1.4.11 : message de chaque résultat (déjà masqué à l'ingestion), pour l'export JSON. */
  messages?: Map<string, string>
}

export async function collectExport(db: Queryable, filter: Omit<FindingFilter, 'limit' | 'offset'>, max = MAX_EXPORT_ROWS): Promise<FindingsExport> {
  const res = await listFindings(db, { ...filter, limit: max + 1, offset: 0 })
  return { items: res.items.slice(0, max), total: res.total, truncated: res.items.length > max, tests_hidden: res.tests_hidden, masked: res.masked }
}

/** Outils d'une ligne : ceux du groupe recoupé en vue consolidée, sinon l'outil lui-même. */
export function toolsOf(row: FindingRow): string[] {
  if (row.component) return row.component.tools
  return row.group?.tools?.length ? [...row.group.tools].sort((a, b) => a.localeCompare(b)) : [row.tool]
}

const CSV_COLUMNS = [
  'project', 'severity', 'status', 'status_until', 'category', 'tools', 'confirmations', 'rule_id', 'title',
  'path', 'line', 'vulnerabilities', 'package', 'package_version', 'fixed_versions', 'fix_version', 'vulnerability_count', 'epss', 'kev', 'malicious',
  'secret_type', 'origin', 'owners', 'is_new', 'first_seen_at', 'mask_reason', 'id',
] as const

/**
 * Cellule CSV : toujours entre guillemets, guillemets doublés ; une valeur qui
 * commencerait une formule de tableur (=, +, -, @, tabulation, retour) est
 * préfixée d'une apostrophe (injection de formule, CWE-1236).
 */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : String(v)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  return `"${s.replace(/"/g, '""')}"`
}

export function findingsCsv(rows: FindingRow[], delimiter: ',' | ';' = ','): string {
  const lines = [CSV_COLUMNS.map(c => csvCell(c)).join(delimiter)]
  for (const r of rows) {
    const tools = toolsOf(r)
    const cells: Record<(typeof CSV_COLUMNS)[number], unknown> = {
      project: r.project_slug,
      severity: r.severity,
      status: r.status,
      status_until: r.status_until,
      category: r.category,
      tools: tools.join(' '),
      confirmations: r.group?.confirmations ?? 1,
      rule_id: r.rule_id,
      title: r.title,
      path: r.path,
      line: r.start_line,
      vulnerabilities: (r.component?.vuln_ids ?? r.vuln_ids).join(' '),
      package: r.package?.name ?? null,
      package_version: r.package?.version ?? null,
      fixed_versions: r.package?.fixed?.join(' ') ?? null,
      fix_version: r.component?.fix_version ?? null,
      vulnerability_count: r.component?.vulnerabilities ?? null,
      epss: r.epss,
      kev: r.kev,
      malicious: r.malicious,
      secret_type: r.secret_type,
      origin: r.origin,
      owners: r.owners.join(' '),
      is_new: r.is_new,
      first_seen_at: r.first_seen_at,
      mask_reason: r.mask_reason ?? null,
      id: r.id,
    }
    lines.push(CSV_COLUMNS.map(c => csvCell(cells[c])).join(delimiter))
  }
  // BOM : un tableur ouvre le fichier en UTF-8 (accents des titres).
  return `\uFEFF${lines.join('\r\n')}\r\n`
}

/** Messages des lignes exportées, jamais pour un secret ni un identifiant codé en dur (l'outil peut citer la valeur) : sans eux, une règle dont le titre est son identifiant ne s'explique pas. */
export async function withMessages(db: Queryable, exp: FindingsExport): Promise<FindingsExport> {
  const r = await db.query<{ id: string, message: string }>(
    `SELECT id, left(message, 600) AS message FROM findings WHERE id = ANY($1::uuid[]) AND message IS NOT NULL
        AND NULLIF(secret_type, '') IS NULL AND category <> 'secrets' AND NOT cwe && ARRAY['CWE-259', 'CWE-321', 'CWE-798']::text[]`, [exp.items.map(i => i.id)])
  return { ...exp, messages: new Map(r.rows.map(x => [x.id, x.message])) }
}

export function findingsJson(exp: FindingsExport, ctx: { grouped: boolean, scan: ExportScan | null, generatedAt: Date, view?: FindingView }): Record<string, unknown> {
  return {
    schema: 'scanoria/findings-export/1',
    generated_at: ctx.generatedAt.toISOString(),
    consolidated: ctx.grouped,
    scan: ctx.scan ? { id: ctx.scan.id, number: ctx.scan.number, project: ctx.scan.project_slug } : null,
    total: exp.total,
    truncated: exp.truncated,
    tests_hidden: exp.tests_hidden ?? 0,
    // 1.4.9 : vue exportée (« todo » = À corriger) et résultats qu'elle masque, par raison.
    view: ctx.view ?? 'all',
    ...(exp.masked && ctx.view === 'todo' ? { masked: exp.masked } : {}),
    items: exp.items.map(r => ({
      id: r.id,
      project: r.project_slug,
      severity: r.severity,
      status: r.status,
      status_until: r.status_until,
      category: r.category,
      tool: r.tool,
      tools: toolsOf(r),
      confirmations: r.group?.confirmations ?? 1,
      rule_id: r.rule_id,
      title: r.title,
      ...(exp.messages ? { message: exp.messages.get(r.id) ?? null } : {}),
      path: r.path,
      line: r.start_line,
      fingerprint: r.fingerprint,
      vulnerabilities: r.component?.vuln_ids ?? r.vuln_ids,
      // 1.4.11 : toutes les failles de cette version du paquet, et la version qui les corrige.
      ...(r.component ? { component: { vulnerabilities: r.component.vulnerabilities, fix_version: r.component.fix_version } } : {}),
      package: r.package,
      epss: r.epss,
      kev: r.kev,
      malicious: r.malicious,
      secret_type: r.secret_type,
      secret_state: r.secret_state,
      origin: r.origin,
      owners: r.owners,
      is_new: r.is_new,
      first_seen_at: r.first_seen_at,
      mask_reason: r.mask_reason ?? null,
      // Membres du groupe recoupé (F16) : les résultats fusionnés dans cette ligne.
      ...(ctx.grouped && r.group && r.group.members.length > 1
        ? { merged: r.group.members.map(m => ({ id: m.id, tool: m.tool, severity: m.severity, status: m.status })) }
        : {}),
    })),
  }
}

/** SARIF 2.1.0 fusionné des lignes exportées ; versions des modules si l'export vise une analyse. */
export async function findingsSarif(db: Queryable, exp: FindingsExport, scanId: string | null): Promise<Record<string, unknown>> {
  const ids = exp.items.map(r => r.id)
  const extra = await db.query<{ id: string, message: string | null, end_line: number | null, cwe: string[], data_flow: DataFlowStep[] | null }>(
    'SELECT id, message, end_line, cwe, data_flow FROM findings WHERE id = ANY($1::uuid[])', [ids])
  const more = new Map(extra.rows.map(r => [r.id, r]))
  const versions = new Map<string, string>()
  if (scanId) {
    const mods = await db.query<{ module_id: string, module_version: string }>(
      'SELECT module_id, module_version FROM scan_modules WHERE scan_id = $1', [scanId])
    for (const m of mods.rows) versions.set(m.module_id, m.module_version)
  }
  const rows: SarifRow[] = exp.items.map(r => ({
    tool: r.tool,
    rule_id: r.rule_id,
    severity: r.severity,
    title: r.title,
    message: more.get(r.id)?.message ?? null,
    path: r.path,
    start_line: r.start_line,
    end_line: more.get(r.id)?.end_line ?? null,
    fingerprint: r.fingerprint,
    cwe: more.get(r.id)?.cwe ?? [],
    vuln_ids: r.vuln_ids,
    status: r.status,
    category: r.category,
    secret_type: r.secret_type,
    data_flow: more.get(r.id)?.data_flow ?? null,
  }))
  return sarifDocument(rows, versions, exp.truncated, (_row, i) => {
    const tools = toolsOf(exp.items[i]!)
    return tools.length > 1 ? { 'scanoria/confirmed-by': tools } : {}
  })
}
