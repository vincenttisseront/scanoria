// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Applications en ligne (série 1.6) : une cible DAST déclarée, vue par ce que
// ses tests ont donné. Lecture seule. Règle de la page : un test qui n'a pas
// atteint l'application ne dit rien d'elle. Ses résultats viennent donc du
// dernier test concluant, et restent absents (null, jamais 0) s'il n'y en a pas.

import type { Queryable } from '../utils/db'
import { UUID_V4_RE } from '#shared/schemas'
import {
  accessConclusive, parseAccess, worstAccess,
  type AccessState, type ModuleAccess, type Monitoring, type OnlineApplication, type OnlineScan, type SeverityCounts, type SecondAccount, type TestAccount,
} from '#shared/online'
import { accountOf, secondAccountOf } from './account'
import { cveChecks } from './exploits'
import { monitoringOf } from './monitor'
import { FACT_MODULE, lastFact, type FactSource } from './facts'
import { readyModules } from './routes'
import { lastDns } from './tls'
import { versionOf, versionSourceOf } from './version'
import type { RoutesReport } from '#shared/online-routes'
import type { RolesReport } from '#shared/online-roles'
import type { ApiReport } from '#shared/online-api'
import type { CveCheck } from '#shared/online-cves'
import type { VersionSource, VersionVerdict } from '#shared/online-version'
import type { ScriptsReport } from '#shared/online-scripts'
import type { DnsReport, TlsReport } from '#shared/online-tls'

export const SCAN_HISTORY = 20

interface TargetRow {
  id: string
  name: string
  url: string
  kind: 'permanent' | 'ephemeral'
  mode: 'passive' | 'active'
  state: string
  project_id: string | null
  project_name: string | null
}
interface ScanRow {
  id: string
  target_id: string
  number: number
  status: string
  verdict: OnlineScan['verdict']
  mode: OnlineScan['mode']
  queued_at: Date
  finished_at: Date | null
  monitored: boolean
  targeted: boolean
  access: { module_id: string, state: string, ok: boolean, detail: Record<string, unknown> }[]
}

const TARGETS = `SELECT t.id::text, t.name, t.url, t.kind, t.mode,
       CASE WHEN t.state = 'active' AND t.expires_at <= now() THEN 'expired'
            WHEN t.state = 'active' AND t.addresses = '{}' THEN 'pending' ELSE t.state END AS state,
       t.project_id::text, p.name AS project_name
  FROM dast_targets t LEFT JOIN projects p ON p.id = t.project_id
 WHERE t.state <> 'removed'`

/** Derniers tests de chaque cible, du plus récent au plus ancien. */
const SCANS = `SELECT s.*, EXISTS (SELECT 1 FROM dast_monitor_runs r WHERE r.scan_id = s.id) AS monitored, COALESCE((SELECT jsonb_agg(jsonb_build_object('module_id', a.module_id, 'state', a.state, 'detail', a.detail,
                                                             'ok', COALESCE(m.status = 'ok', false)) ORDER BY a.module_id)
                         FROM dast_access a LEFT JOIN scan_modules m ON m.scan_id = a.scan_id AND m.module_id = a.module_id
                        WHERE a.scan_id = s.id), '[]'::jsonb) AS access
  FROM (SELECT id, dast_target_id::text AS target_id, number, status, verdict, dast_mode AS mode, queued_at, finished_at, dast_cves IS NOT NULL AS targeted,
               row_number() OVER (PARTITION BY dast_target_id ORDER BY queued_at DESC, number DESC) AS rank
          FROM scans WHERE dast_target_id = ANY($1::uuid[])) s
 WHERE s.rank <= $2 ORDER BY s.rank`

function toScan(r: ScanRow): OnlineScan {
  const modules: ModuleAccess[] = r.access.flatMap((a) => {
    const access = parseAccess({ ...a.detail, state: a.state })
    return access ? [{ module_id: a.module_id, ...access }] : []
  })
  return {
    id: r.id, number: r.number, status: r.status, verdict: r.verdict, mode: r.mode,
    queued_at: r.queued_at.toISOString(), finished_at: r.finished_at?.toISOString() ?? null,
    access: worstAccess(modules.map(m => m.state)), modules, monitored: r.monitored, targeted: r.targeted,
  }
}

const isDone = (s: { status: string }) => s.status === 'done' || s.status === 'error'

type AccessRow = ScanRow['access'][number]
const concluded = (a: AccessRow) => a.ok && accessConclusive(a.state as AccessState)

/** Dernier test complet terminé dont au moins un module a atteint l'application et fini son travail. */
function conclusive(scans: ScanRow[]): ScanRow | undefined {
  return scans.find(s => s.status === 'done' && !s.targeted && s.access.some(concluded))
}

/** Un outil manqué ou une application en partie cachée : l'absence de résultat ne vaut que pour la partie vue. */
const partial = (s: ScanRow) => s.access.some(a => !a.ok || a.state !== 'reached' || parseAccess({ ...a.detail, state: a.state })?.session?.during === false)

async function countFindings(db: Queryable, scanIds: string[]): Promise<Map<string, SeverityCounts>> {
  const out = new Map(scanIds.map(id => [id, { critical: 0, high: 0, medium: 0, low: 0, info: 0 }]))
  if (!scanIds.length) return out
  const { rows } = await db.query<{ scan_id: string, severity: keyof SeverityCounts, n: number }>(
    `SELECT sf.scan_id::text, f.severity, count(*)::int AS n
       FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
      WHERE sf.scan_id = ANY($1::uuid[]) AND f.category = 'dast'
        AND (f.status IN ('new', 'confirmed') OR (f.status = 'accepted' AND f.status_until < current_date))
      GROUP BY 1, 2`, [scanIds])
  for (const r of rows) {
    const c = out.get(r.scan_id)
    if (c && r.severity in c) c[r.severity] = r.n
  }
  return out
}

function build(t: TargetRow, scans: ScanRow[], counts: Map<string, SeverityCounts>): OnlineApplication {
  const last = scans.find(s => isDone(s) && !s.targeted)
  const source = conclusive(scans)
  return {
    ...t,
    last_scan: last ? toScan(last) : null,
    running: scans.some(s => !s.targeted && !isDone(s) && s.status !== 'cancelled'),
    findings: source ? counts.get(source.id) ?? null : null,
    findings_partial: source ? partial(source) : false,
    findings_scan_id: source?.id ?? null,
    findings_at: source ? (source.finished_at ?? source.queued_at).toISOString() : null,
  }
}

async function load(db: Queryable, targets: TargetRow[]) {
  const { rows } = await db.query<ScanRow>(SCANS, [targets.map(t => t.id), SCAN_HISTORY])
  const byTarget = new Map<string, ScanRow[]>()
  for (const r of rows) byTarget.set(r.target_id, [...(byTarget.get(r.target_id) ?? []), r])
  const sources = [...byTarget.values()].flatMap(s => conclusive(s)?.id ?? [])
  return { byTarget, counts: await countFindings(db, sources) }
}

export async function listApplications(db: Queryable): Promise<OnlineApplication[]> {
  const { rows } = await db.query<TargetRow>(`${TARGETS} ORDER BY t.name LIMIT 500`)
  const { byTarget, counts } = await load(db, rows)
  return rows.map(t => build(t, byTarget.get(t.id) ?? [], counts))
}

export interface ApplicationDetail {
  application: OnlineApplication
  scans: OnlineScan[]
  monitoring: Monitoring | null
  account: TestAccount | null
  second_account: SecondAccount | null
  routes: (RoutesReport & FactSource) | null
  tls: (TlsReport & FactSource) | null
  scripts: (ScriptsReport & FactSource) | null
  roles: (RolesReport & FactSource) | null
  api: (ApiReport & FactSource) | null
  dns: (DnsReport & { at: string }) | null
  /** Failles exploitées signalées par la veille (T10). */
  cves: CveCheck[]
  /** Version en ligne comparée aux releases (T9). */
  version: (VersionVerdict & FactSource & { complete: boolean }) | null
  version_source: VersionSource | null
  /** Modules des contrôles en ligne installés et actifs. */
  ready: string[]
}

export async function getApplication(db: Queryable, id: string, withUsername = false): Promise<ApplicationDetail | null> {
  if (!UUID_V4_RE.test(id)) return null
  const { rows } = await db.query<TargetRow>(`${TARGETS} AND t.id = $1`, [id])
  const t = rows[0]
  if (!t) return null
  const { byTarget, counts } = await load(db, [t])
  const scans = byTarget.get(t.id) ?? []
  return {
    application: build(t, scans, counts), scans: scans.map(toScan), monitoring: await monitoringOf(db, t.id), account: await accountOf(db, t.id, withUsername),
    second_account: await secondAccountOf(db, t.id, withUsername), roles: await lastFact(db, t.id, 'roles'), api: await lastFact(db, t.id, 'api'),
    routes: await lastFact(db, t.id, 'routes'), tls: await lastFact(db, t.id, 'tls'), scripts: await lastFact(db, t.id, 'scripts'), dns: await lastDns(db, t.id),
    cves: await cveChecks(db, t.id), version: await versionOf(db, t.id, t.project_id), version_source: await versionSourceOf(db, t.id),
    ready: await readyModules(Object.values(FACT_MODULE)),
  }
}
