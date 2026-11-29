// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : notifications de fin d'analyse (contrat 43), appelées par la file
// d'analyses après le verdict : échec (G12, G20), gate bloquant ou non
// concluant, résumé (I5 joint à l'envoi), nouveau secret (F7), KEV (H3) et
// MAL- (H4). Module léger (aucun transport) : il est aussi chargé par le
// service scanoria-worker. Ne lève jamais.

import type { Queryable } from '../utils/db'
import { notify, type NotifyData, type NotifyItem } from './index'

export function projectOf(r: { project_id: string, slug: string, name: string }): NotifyData['project'] {
  return { id: r.project_id, slug: r.slug, name: r.name }
}

interface ScanRow {
  id: string
  number: number
  ref: string
  status: string
  verdict: string | null
  verdict_details: { reasons?: { code?: string, blocking?: boolean, count?: number, severity?: string | null, module?: string | null }[], counts?: Record<string, number> } | null
  error: { code?: string, class?: string } | null
  trigger: string
  project_id: string
  slug: string
  name: string
}

const FINDINGS_OF_SCAN = `
  FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
 WHERE sf.scan_id = $1 AND f.status NOT IN ('fixed', 'false-positive')
   AND (f.origin <> 'ai' OR f.ai_confirmed_at IS NOT NULL)`

/** Fin d'une analyse (worker.ts, après le verdict) : échec, gate, résumé, secrets, KEV, MAL-. */
export async function notifyScan(db: Queryable, scanId: string): Promise<void> {
  try {
    const s = (await db.query<ScanRow>(
      `SELECT s.id::text, s.number, s.ref, s.status, s.verdict, s.verdict_details, s.error, s.trigger, p.id::text AS project_id, p.slug, p.name
         FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = $1 AND s.trigger <> 'trial'`, [scanId])).rows[0]
    if (!s) return
    const scan = { id: s.id, number: s.number, ref: s.ref, status: s.status, verdict: s.verdict }
    const base = { projectId: s.project_id, data: { project: projectOf(s), scan, link: `/scans/${s.id}` } }
    if (s.status === 'error') {
      const failed = await db.query<{ module_id: string, status: string, error_class: string | null }>(
        `SELECT module_id, status, error_class FROM scan_modules WHERE scan_id = $1 AND status IN ('error', 'timeout', 'oom', 'invalid-output', 'missing')
          ORDER BY module_id LIMIT 20`, [scanId]).catch(() => ({ rows: [] as { module_id: string, status: string, error_class: string | null }[] }))
      await notify(db, {
        ...base, event: 'scan.failed', dedupKey: `scan.failed:${s.id}`,
        data: { ...base.data, facts: { error: s.error?.code ?? null, error_class: s.error?.class ?? null }, items: failed.rows.map(m => ({ kind: 'module', label: m.module_id, detail: [m.status, m.error_class].filter(Boolean).join(' · ') })) },
      })
    }
    if (s.verdict === 'failed' || s.verdict === 'inconclusive') {
      const reasons = (s.verdict_details?.reasons ?? []).filter(r => r.blocking).slice(0, 20)
      await notify(db, {
        ...base, event: 'gate.blocked', dedupKey: `gate.blocked:${s.id}`,
        data: { ...base.data, items: reasons.map(r => ({ kind: 'reason', label: String(r.code ?? '?'), severity: r.severity ?? undefined, detail: [r.count !== undefined ? `× ${r.count}` : '', r.module ?? ''].filter(Boolean).join(' · ') || undefined })) },
      })
    }
    if (s.status === 'done' && s.trigger !== 'recorrelate') {
      const news = await db.query<{ severity: string, n: number }>(
        `SELECT f.severity, count(*)::int AS n ${FINDINGS_OF_SCAN} AND sf.is_new GROUP BY f.severity`, [scanId])
      const facts: Record<string, number> = { new_critical: 0, new_high: 0, new_medium: 0, new_low: 0, new_info: 0 }
      for (const r of news.rows) facts[`new_${r.severity}`] = r.n
      await notify(db, { ...base, event: 'scan.summary', dedupKey: `scan.summary:${s.id}`, data: { ...base.data, facts } })
    }
    await notifyFindings(db, s, scan)
  }
  catch (err) {
    console.error(`[notify] scan ${scanId}: ${(err as Error).message}`)
  }
}

interface FindingRow { id: string, tool: string, rule_id: string, severity: string, title: string, path: string | null, start_line: number | null, secret_type: string | null, vuln_ids: string[], malicious: boolean, kev: boolean, first: boolean }

/** Secrets nouveaux, KEV et MAL- d'une analyse : un envoi par résultat (regroupés par rafale). */
async function notifyFindings(db: Queryable, s: ScanRow, scan: NotifyData['scan']): Promise<void> {
  const { rows } = await db.query<FindingRow>(
    `SELECT f.id::text, f.tool, f.rule_id, f.severity, f.title, f.path, f.start_line, f.secret_type, f.vuln_ids, f.malicious,
            EXISTS (SELECT 1 FROM vuln_intel v WHERE v.kev AND v.vuln_id = ANY(f.vuln_ids)) AS kev,
            f.first_scan_id = $1 AS first
       ${FINDINGS_OF_SCAN}
        AND ((f.secret_type IS NOT NULL AND f.first_scan_id = $1) OR f.malicious
             OR EXISTS (SELECT 1 FROM vuln_intel v WHERE v.kev AND v.vuln_id = ANY(f.vuln_ids)))
      ORDER BY f.id LIMIT 500`, [s.id])
  const where = (r: FindingRow) => (r.path ? `${r.path}${r.start_line ? `:${r.start_line}` : ''}` : undefined)
  for (const f of rows) {
    const item = (label: string): NotifyItem => ({ kind: 'finding', id: f.id, label, severity: f.severity, detail: where(f) })
    const common = { projectId: s.project_id, data: { project: projectOf(s), scan } }
    if (f.secret_type && f.first) {
      await notify(db, { ...common, event: 'secret.new', dedupKey: `secret.new:${f.id}`, data: { ...common.data, items: [item(`${f.secret_type} (${f.tool})`)], link: `/findings?project_id=${s.project_id}&secret=true` } })
    }
    if (f.malicious) {
      await notify(db, { ...common, event: 'finding.malicious', dedupKey: `finding.malicious:${f.id}`, data: { ...common.data, items: [item(`${f.vuln_ids.filter(v => v.startsWith('MAL-')).slice(0, 3).join(', ') || f.rule_id} · ${f.title}`)], link: `/findings?project_id=${s.project_id}&malicious=true` } })
    }
    if (f.kev) {
      await notify(db, { ...common, event: 'finding.kev', dedupKey: `finding.kev:${f.id}`, data: { ...common.data, items: [item(`${f.vuln_ids.slice(0, 3).join(', ')} · ${f.title}`)], link: `/findings?project_id=${s.project_id}&kev=true` } })
    }
  }
}
