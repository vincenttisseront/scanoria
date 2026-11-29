// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Résumé d'une analyse au format « Generic Findings Import » de DefectDojo
// (0.10, chantier B). Dédupliqué : un résultat par empreinte stable (G19),
// puis un seul par clé de recoupement (F16), à la gravité la plus haute. Rien
// de secret ne sort : la valeur d'un secret n'est jamais en base (§ 6.3), et
// le message d'un résultat de secret, qui peut citer un extrait, n'est pas
// envoyé. Les résultats d'un module d'analyse par IA non confirmés restent
// dans la console (§ 3.5).

import type { Queryable } from '../utils/db'

export const MAX_EXPORTED_FINDINGS = 10_000
const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
const DOJO_SEVERITY: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }

export interface ExportRow {
  id: string
  fingerprint: string
  tool: string
  rule_id: string
  category: string
  severity: string
  title: string
  message: string | null
  path: string | null
  start_line: number | null
  cwe: string[]
  vuln_ids: string[]
  package: { name?: unknown, version?: unknown, fixed?: unknown } | null
  secret_type: string | null
  status: string
  correlation_key: string | null
  is_new: boolean
}

export interface GenericFinding {
  title: string
  severity: string
  description: string
  date: string
  static_finding: true
  dynamic_finding: false
  active: boolean
  verified: boolean
  false_p: boolean
  unique_id_from_tool: string
  vuln_id_from_tool: string
  file_path?: string
  line?: number
  cwe?: number
  vulnerability_ids?: string[]
  component_name?: string
  component_version?: string
  mitigation?: string
  references?: string
  tags: string[]
}

function clip(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s
}

function isSecret(r: ExportRow): boolean {
  return r.secret_type !== null || r.category === 'secrets'
}

function cweNumber(list: string[]): number | undefined {
  for (const c of list) {
    const m = /^CWE-(\d{1,6})$/i.exec(c)
    if (m) return Number(m[1])
  }
  return undefined
}

/** Un résultat par clé de recoupement (F16) : la gravité la plus haute l'emporte, les outils sont cumulés. */
export function dedupe(rows: ExportRow[]): { row: ExportRow, tools: string[] }[] {
  const groups = new Map<string, { row: ExportRow, tools: Set<string> }>()
  for (const r of rows) {
    const key = r.correlation_key ? `c:${r.correlation_key}` : `f:${r.fingerprint}`
    const g = groups.get(key)
    if (!g) {
      groups.set(key, { row: r, tools: new Set([r.tool]) })
      continue
    }
    g.tools.add(r.tool)
    if ((SEVERITY_RANK[r.severity] ?? 0) > (SEVERITY_RANK[g.row.severity] ?? 0)) g.row = r
  }
  return [...groups.values()].map(g => ({ row: g.row, tools: [...g.tools].sort((a, b) => a.localeCompare(b)) }))
}

export function toGeneric(r: ExportRow, tools: string[], date: string): GenericFinding {
  const secret = isSecret(r)
  const lines = [
    secret ? `Secret (${r.secret_type ?? 'generic'}) detected by ${tools.join(', ')}; the value never leaves Scanoria.` : (r.message ?? r.title),
    '',
    `Tools: ${tools.join(', ')}`,
    `Rule: ${r.rule_id}`,
    `Scanoria status: ${r.status}${r.is_new ? ' (new in this scan)' : ''}`,
  ]
  const f: GenericFinding = {
    title: clip(r.title, 500),
    severity: DOJO_SEVERITY[r.severity] ?? 'Info',
    description: clip(lines.join('\n'), 8000),
    date,
    static_finding: true,
    dynamic_finding: false,
    active: r.status !== 'fixed' && r.status !== 'false-positive',
    verified: r.status === 'confirmed',
    false_p: r.status === 'false-positive',
    unique_id_from_tool: r.fingerprint,
    vuln_id_from_tool: clip(r.rule_id, 500),
    tags: ['scanoria', ...(r.is_new ? ['new'] : [])],
  }
  if (r.path) f.file_path = clip(r.path, 1000)
  if (r.start_line && r.start_line > 0) f.line = r.start_line
  const cwe = cweNumber(r.cwe)
  if (cwe) f.cwe = cwe
  const ids = r.vuln_ids.filter(v => /^[A-Za-z][A-Za-z0-9._:-]{2,99}$/.test(v)).slice(0, 20)
  if (ids.length) {
    f.vulnerability_ids = ids
    f.references = ids.join('\n')
  }
  const pkg = r.package
  if (pkg && typeof pkg.name === 'string') f.component_name = clip(pkg.name, 500)
  if (pkg && typeof pkg.version === 'string') f.component_version = clip(pkg.version, 100)
  const fixed = Array.isArray(pkg?.fixed) ? (pkg.fixed as unknown[]).filter((v): v is string => typeof v === 'string').slice(0, 10) : []
  if (fixed.length) f.mitigation = `Upgrade to ${fixed.join(', ')}`
  return f
}

/** Résultats de l'analyse, prêts à importer (au plus MAX_EXPORTED_FINDINGS, les plus graves d'abord). */
export async function buildReport(db: Queryable, scanId: string, date: string): Promise<{ findings: GenericFinding[], truncated: boolean }> {
  const { rows } = await db.query<ExportRow>(
    `SELECT f.id::text, f.fingerprint, f.tool, f.rule_id, f.category, f.severity, f.title, f.message, f.path,
            f.start_line, f.cwe, f.vuln_ids, f.package, f.secret_type, f.status, f.correlation_key, sf.is_new
       FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
      WHERE sf.scan_id = $1 AND (f.origin <> 'ai' OR f.ai_confirmed_at IS NOT NULL)
      ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.fingerprint
      LIMIT $2`, [scanId, MAX_EXPORTED_FINDINGS + 1])
  const truncated = rows.length > MAX_EXPORTED_FINDINGS
  const groups = dedupe(rows.slice(0, MAX_EXPORTED_FINDINGS))
  return { findings: groups.map(g => toGeneric(g.row, g.tools, date)), truncated }
}
