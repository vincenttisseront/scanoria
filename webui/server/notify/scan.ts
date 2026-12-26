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
import { monitoredTarget, notifyMonitoring, notifyExploits, targetedApplication } from '../online/notify'
import type { FailureCause } from './render'
import { DIAGNOSE_FAILED_STATES } from '../ai/tasks/diagnose'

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

/** États d'un module en échec (G12) : les mêmes que ceux qui demandent le diagnostic I15. */
const FAILED_STATES: readonly string[] = DIAGNOSE_FAILED_STATES

/** Raisons de verdict qui ne disent qu'un module en échec : déjà portées par « Analyse en échec ». */
const MODULE_FAILURE_REASONS = new Set(['module-error', 'module-missing', 'output-invalid'])

interface FailedModuleRow { module_id: string, status: string, error_class: string | null, total: number }

/** Cause d'un module en échec, sans IA : état du module, puis classe d'erreur (G12). */
export function moduleCause(m: { status: string, error_class: string | null }): FailureCause {
  switch (m.status) {
    case 'oom': return 'memory'
    case 'timeout': return 'timeout'
    case 'missing': return 'image'
    case 'invalid-output': return 'invalid-output'
  }
  if (m.error_class === 'infra') return 'infrastructure'
  if (m.error_class === 'input') return 'invalid-input'
  if (m.error_class === 'tool') return 'tool-error'
  return 'unknown'
}

/**
 * Cause d'une analyse en échec : celle du premier module en échec dans
 * l'ordre de gravité pour l'exploitant (mémoire, délai, image, appliance…),
 * ou, sans module en échec, la classe de l'erreur de l'analyse.
 */
export function failureCause(modules: { status: string, error_class: string | null }[], scanError: { code?: string, class?: string } | null): FailureCause {
  const order: FailureCause[] = ['memory', 'timeout', 'image', 'infrastructure', 'invalid-output', 'tool-error', 'invalid-input', 'unknown']
  const causes = new Set(modules.map(moduleCause))
  const first = order.find(c => causes.has(c))
  if (first) return first
  if (scanError?.code === 'timeout') return 'timeout'
  if (scanError?.code === 'oom') return 'memory'
  return moduleCause({ status: '', error_class: scanError?.class ?? null })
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
    // Échec d'infrastructure ou d'outil (G12, après les relances) : analyse en erreur, ou
    // terminée avec des modules en échec (verdict non concluant, G13). La cause est
    // déduite des états des modules ; le diagnostic IA (I15) est joint à l'envoi s'il existe.
    let failed = s.status === 'error' || s.status === 'done'
      ? (await db.query<FailedModuleRow>(
          `SELECT module_id, status, error_class, count(*) OVER ()::int AS total FROM scan_modules WHERE scan_id = $1 AND status = ANY($2::text[])
            ORDER BY module_id LIMIT 20`, [scanId, FAILED_STATES]).catch(() => ({ rows: [] as FailedModuleRow[] }))).rows
      : []
    // 1.6.2 (T2) : un test de surveillance ne signale que les écarts ; une panne d'outil reste signalée.
    const monitored = await monitoredTarget(db, s.id)
    // 1.6.17 (T10) : un contrôle ciblé ne signale qu'une faille vue.
    const targeted = await targetedApplication(db, s.id)
    if (monitored || targeted) {
      const notReached = new Set((await db.query<{ module_id: string }>(
        `SELECT module_id FROM dast_access WHERE scan_id = $1 AND state IN ('blocked', 'degraded', 'unreachable', 'login-failed')`, [scanId])).rows.map(r => r.module_id))
      failed = failed.filter(m => !notReached.has(m.module_id))
    }
    const failedSent = s.status === 'error' || failed.length > 0
    if (failedSent) {
      await notify(db, {
        ...base, event: 'scan.failed', dedupKey: `scan.failed:${s.id}`,
        data: {
          ...base.data,
          facts: { cause: failureCause(failed, s.error), failed_modules: (monitored || targeted) && failed.length < 20 ? failed.length : failed[0]?.total ?? 0, error: s.error?.code ?? null, error_class: s.error?.class ?? null },
          items: failed.map(m => ({ kind: 'module', label: m.module_id, detail: [m.status, m.error_class].filter(Boolean).join(' · ') })),
        },
      })
    }
    if (targeted) {
      await notifyExploits(db, targeted, s.id, s.project_id, { project: projectOf(s), scan })
      return
    }
    if (monitored) {
      await notifyMonitoring(db, monitored, s.id, s.project_id, { project: projectOf(s), scan })
      return
    }
    const blocking = (s.verdict_details?.reasons ?? []).filter(r => r.blocking)
    // Gate non concluant du seul fait d'un module en échec : « Analyse en échec » vient d'en
    // porter la cause ; un second message pour la même analyse n'apprendrait rien.
    const onlyModuleFailures = failedSent && blocking.length > 0 && blocking.every(r => MODULE_FAILURE_REASONS.has(String(r.code)))
    if ((s.verdict === 'failed' || s.verdict === 'inconclusive') && !onlyModuleFailures) {
      const reasons = blocking.slice(0, 20)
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
