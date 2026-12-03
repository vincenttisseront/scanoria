// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : relevé des métriques de l'appliance pour GET /metrics.
// - Sources : état publié par le service root (services, disques,
//   certificat, file du helper, pare-feu), état des modules (santé, bases) et
//   la base de la console (analyses, verdicts, résultats, sauvegardes,
//   sessions, IA, DAST, notifications).
// - Aucune étiquette à forte cardinalité : ni utilisateur, ni projet, ni
//   dépôt, ni chemin ; seulement des valeurs d'un ensemble borné (états,
//   gravités, identifiants de modules du catalogue, services de l'appliance).
// - Aucune donnée sensible : des comptes, des âges et des tailles.
// - Chaque partie est indépendante : une partie en erreur ne fait que
//   compter dans scanoria_metrics_collect_errors.
// - Réponse gardée CACHE_MS millisecondes ; un seul relevé à la fois ; borné
//   à COLLECT_TIMEOUT_MS (au-delà, le dernier relevé est resservi, ou 503).

import type { Queryable } from '../utils/db'
import { getConfig } from '../utils/config'
import { getRunningVersion, readPublishedState, stateSection } from '../utils/appliance'
import { readModulesState, type ModulesState } from '../utils/catalog'
import { renderMetrics, type MetricFamily, type Sample } from './format'
import { serverStateFromCalls } from '../ai/queue'

export const CACHE_MS = 10_000
export const COLLECT_TIMEOUT_MS = 8_000

const MODULE_ID_RE = /^[a-z0-9][a-z0-9-]{0,40}$/
const SERVICE_RE = /^[a-z0-9][a-z0-9@._-]{0,80}\.(service|timer|path)$/
const MOUNT_RE = /^\/[a-z0-9/_-]{0,40}$/
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
const SCAN_ACTIVE = ['queued', 'dispatched', 'running', 'ingesting'] as const
const SCAN_FINISHED = ['done', 'error', 'cancelled'] as const
const VERDICTS = ['passed', 'failed', 'inconclusive'] as const

export interface CollectSources {
  state: () => Promise<{ available: boolean, age_seconds?: number, state: Record<string, unknown> | null }>
  modules: () => Promise<ModulesState | null>
  version: () => Promise<string>
  now: () => number
}

export const defaultSources: CollectSources = {
  state: () => readPublishedState(getConfig().stateFile),
  modules: () => readModulesState(getConfig().modulesStateFile).catch(() => null),
  version: () => getRunningVersion(getConfig().versionFile),
  now: () => Date.now(),
}

class Families {
  readonly list: MetricFamily[] = []
  errors = 0
  gauge(name: string, help: string, samples: Sample[] | number): void {
    this.list.push({ name, help, type: 'gauge', samples: typeof samples === 'number' ? [{ value: samples }] : samples })
  }
}

const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : Number(v) || 0)
const seconds = (iso: unknown, now: number): number | null => {
  const t = typeof iso === 'string' || iso instanceof Date ? new Date(iso).getTime() : Number.NaN
  return Number.isFinite(t) ? Math.max(0, Math.round((now - t) / 1000)) : null
}

function fromState(f: Families, pub: Awaited<ReturnType<CollectSources['state']>>, now: number): void {
  f.gauge('scanoria_state_available', 'Health snapshot published by the root service is fresh (1) or missing or stale (0)', pub.available ? 1 : 0)
  if (pub.age_seconds !== undefined) f.gauge('scanoria_state_age_seconds', 'Age of the health snapshot published by the root service', pub.age_seconds)
  const st = pub.state
  if (!st) return
  const services = stateSection<Record<string, string>>(st, 'services') ?? {}
  f.gauge('scanoria_service_up', 'Appliance systemd unit active (1) or not (0)',
    Object.entries(services).filter(([k]) => SERVICE_RE.test(k)).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => ({ labels: { unit: k }, value: v === 'active' ? 1 : 0 })))
  const disks = (Array.isArray(st.disks) ? st.disks : []) as { mount?: unknown, size_mb?: unknown, avail_mb?: unknown }[]
  const d = disks.filter(x => typeof x.mount === 'string' && MOUNT_RE.test(x.mount))
  f.gauge('scanoria_disk_size_bytes', 'Size of an appliance file system', d.map(x => ({ labels: { mount: x.mount as string }, value: num(x.size_mb) * 1048576 })))
  f.gauge('scanoria_disk_available_bytes', 'Space available on an appliance file system', d.map(x => ({ labels: { mount: x.mount as string }, value: num(x.avail_mb) * 1048576 })))
  const tls = stateSection<{ mode?: string, not_after?: string | null, ca_not_after?: string | null }>(st, 'tls')
  const days = (iso: string | null | undefined) => {
    const t = iso ? Date.parse(iso) : Number.NaN
    return Number.isFinite(t) ? Math.floor((t - now) / 86_400_000) : null
  }
  const cert = days(tls?.not_after)
  const ca = days(tls?.ca_not_after)
  f.gauge('scanoria_tls_certificate_days_remaining', 'Days before the TLS certificate of the appliance expires (negative: expired)',
    ([cert !== null ? { labels: { certificate: 'server' }, value: cert } : null, ca !== null ? { labels: { certificate: 'internal-ca' }, value: ca } : null] as (Sample | null)[]).filter((x): x is Sample => !!x))
  const helper = stateSection<{ busy?: boolean, queue_length?: number }>(st, 'helper')
  if (helper) {
    f.gauge('scanoria_helper_busy', 'Root service is processing a request', helper.busy ? 1 : 0)
    f.gauge('scanoria_helper_queue_length', 'Requests waiting for the root service', num(helper.queue_length))
  }
  const fw = stateSection<{ loaded?: boolean }>(st, 'firewall')
  if (fw) f.gauge('scanoria_firewall_loaded', 'Appliance firewall rules loaded', fw.loaded ? 1 : 0)
  const upd = stateSection<{ available?: boolean }>(st, 'update')
  if (upd) f.gauge('scanoria_update_available', 'A newer appliance version is available', upd.available ? 1 : 0)
  const selftest = stateSection<{ status?: string, finished_at?: string }>(st, 'selftest')
  if (selftest?.status) {
    f.gauge('scanoria_selftest_status', 'Last self-test result (1 for the current status)', ['pass', 'warn', 'fail'].map(s => ({ labels: { status: s }, value: selftest.status === s ? 1 : 0 })))
    const age = seconds(selftest.finished_at, now)
    if (age !== null) f.gauge('scanoria_selftest_age_seconds', 'Age of the last self-test', age)
  }
}

function fromModules(f: Families, m: ModulesState | null, now: number): void {
  if (!m) return
  const mods = m.modules.filter(x => MODULE_ID_RE.test(x.id)).sort((a, b) => a.id.localeCompare(b.id))
  f.gauge('scanoria_module_up', 'Installed module healthy and enabled (1) or not (0)', mods.map(x => ({ labels: { module: x.id, type: x.type }, value: x.enabled && x.status === 'healthy' ? 1 : 0 })))
  f.gauge('scanoria_module_enabled', 'Installed module enabled', mods.map(x => ({ labels: { module: x.id, type: x.type }, value: x.enabled ? 1 : 0 })))
  const feeds = m.feeds.filter(x => MODULE_ID_RE.test(x.id)).sort((a, b) => a.id.localeCompare(b.id))
  f.gauge('scanoria_feed_age_seconds', 'Age of a vulnerability feed (time since its last successful update)',
    feeds.map(x => ({ labels: { feed: x.id }, value: seconds(x.updated_at, now) ?? Number.NaN })))
  f.gauge('scanoria_feed_ok', 'Vulnerability feed usable (1) or stale, failed or missing (0)', feeds.map(x => ({ labels: { feed: x.id }, value: x.status === 'ok' ? 1 : 0 })))
}

type Part = (db: Queryable, f: Families, now: number) => Promise<void>

const scansPart: Part = async (db, f) => {
  const active = (await db.query<{ status: string, n: number, oldest: number | null }>(
    `SELECT status, count(*)::int AS n, EXTRACT(EPOCH FROM now() - min(queued_at))::float8 AS oldest
       FROM scans WHERE status IN ('queued', 'dispatched', 'running', 'ingesting') GROUP BY status`)).rows
  f.gauge('scanoria_scans', 'Scans waiting or in progress, by status', SCAN_ACTIVE.map(s => ({ labels: { status: s }, value: active.find(r => r.status === s)?.n ?? 0 })))
  const queued = active.find(r => r.status === 'queued')
  f.gauge('scanoria_scan_queue_oldest_seconds', 'Wait time of the oldest queued scan (0 when the queue is empty)', Math.round(queued?.oldest ?? 0))
  const done = (await db.query<{ status: string, verdict: string | null, n: number }>(
    `SELECT status, verdict, count(*)::int AS n FROM scans WHERE finished_at > now() - interval '24 hours' GROUP BY status, verdict`)).rows
  f.gauge('scanoria_scans_finished_24h', 'Scans finished during the last 24 hours, by status',
    SCAN_FINISHED.map(s => ({ labels: { status: s }, value: done.filter(r => r.status === s).reduce((a, r) => a + r.n, 0) })))
  f.gauge('scanoria_verdicts_24h', 'Quality gate verdicts of the last 24 hours',
    VERDICTS.map(v => ({ labels: { verdict: v }, value: done.filter(r => r.verdict === v).reduce((a, r) => a + r.n, 0) })))
  const dur = (await db.query<{ p50: number | null, p90: number | null }>(
    `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM finished_at - started_at))::float8 AS p50,
            percentile_cont(0.9) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM finished_at - started_at))::float8 AS p90
       FROM scans WHERE status = 'done' AND started_at IS NOT NULL AND finished_at > now() - interval '24 hours'`)).rows[0]
  f.gauge('scanoria_scan_duration_seconds', 'Duration of the scans finished during the last 24 hours (median and 90th percentile)',
    ([dur?.p50 != null ? { labels: { quantile: '0.5' }, value: Math.round(dur.p50) } : null, dur?.p90 != null ? { labels: { quantile: '0.9' }, value: Math.round(dur.p90) } : null] as (Sample | null)[]).filter((x): x is Sample => !!x))
}

const findingsPart: Part = async (db, f) => {
  const rows = (await db.query<{ severity: string, n: number }>(
    `SELECT f.severity, count(*)::int AS n FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE f.status IN ('new', 'confirmed') AND p.archived_at IS NULL GROUP BY f.severity`)).rows
  f.gauge('scanoria_findings_open', 'Open findings (new or confirmed) of active projects, by normalised severity',
    SEVERITIES.map(s => ({ labels: { severity: s }, value: rows.find(r => r.severity === s)?.n ?? 0 })))
  const secrets = (await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM findings WHERE secret_state = 'to-revoke' AND status NOT IN ('fixed', 'false-positive')`)).rows[0]
  f.gauge('scanoria_secrets_to_revoke', 'Secrets found and not revoked yet', secrets?.n ?? 0)
  const projects = (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM projects WHERE archived_at IS NULL`)).rows[0]
  f.gauge('scanoria_projects', 'Active projects', projects?.n ?? 0)
}

const backupsPart: Part = async (db, f, now) => {
  const last = (await db.query<{ finished_at: Date, size_bytes: string }>(
    `SELECT finished_at, size_bytes FROM backup_runs WHERE status = 'succeeded' ORDER BY finished_at DESC LIMIT 1`)).rows[0]
  f.gauge('scanoria_backup_last_success_timestamp_seconds', 'End of the last successful global backup (Unix time; 0: never)', last ? Math.floor(last.finished_at.getTime() / 1000) : 0)
  if (last) {
    f.gauge('scanoria_backup_last_success_age_seconds', 'Age of the last successful global backup', seconds(last.finished_at, now) ?? 0)
    f.gauge('scanoria_backup_last_size_bytes', 'Size of the last successful global backup', Number(last.size_bytes))
  }
  const runs = (await db.query<{ status: string, n: number }>(
    `SELECT status, count(*)::int AS n FROM backup_runs WHERE created_at > now() - interval '24 hours' GROUP BY status`)).rows
  f.gauge('scanoria_backup_runs_24h', 'Global backups of the last 24 hours, by status',
    ['pending', 'running', 'succeeded', 'failed'].map(s => ({ labels: { status: s }, value: runs.find(r => r.status === s)?.n ?? 0 })))
  const dest = (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM backup_destinations WHERE enabled`)).rows[0]
  f.gauge('scanoria_backup_destinations', 'Enabled backup destinations', dest?.n ?? 0)
}

const sessionsPart: Part = async (db, f) => {
  const s = (await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM sessions WHERE revoked_at IS NULL AND expires_at > now()`)).rows[0]
  f.gauge('scanoria_sessions_active', 'Console sessions not expired nor revoked', s?.n ?? 0)
  const users = (await db.query<{ auth_source: string, n: number }>(
    `SELECT auth_source, count(*)::int AS n FROM users WHERE is_active GROUP BY auth_source`)).rows
  f.gauge('scanoria_users_active', 'Active console accounts, by authentication source',
    ['local', 'ldap', 'oidc'].map(a => ({ labels: { source: a }, value: users.find(r => r.auth_source === a)?.n ?? 0 })))
  const logins = (await db.query<{ outcome: string, n: number }>(
    `SELECT outcome, count(*)::int AS n FROM audit_log WHERE action = 'auth.login' AND occurred_at > now() - interval '1 hour' GROUP BY outcome`)).rows
  f.gauge('scanoria_logins_1h', 'Sign-in attempts of the last hour, by outcome',
    ['success', 'failure'].map(o => ({ labels: { outcome: o }, value: logins.find(r => r.outcome === o)?.n ?? 0 })))
  const locked = (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM users WHERE locked_until > now()`)).rows[0]
  f.gauge('scanoria_users_locked', 'Accounts currently locked after failed sign-ins', locked?.n ?? 0)
}

const aiPart: Part = async (db, f) => {
  const tasks = (await db.query<{ status: string, n: number }>(
    `SELECT status, count(*)::int AS n FROM ai_tasks WHERE status IN ('queued', 'running') GROUP BY status`)).rows
  f.gauge('scanoria_ai_tasks', 'AI tasks waiting or in progress', ['queued', 'running'].map(s => ({ labels: { status: s }, value: tasks.find(r => r.status === s)?.n ?? 0 })))
  const failed = (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM ai_tasks WHERE status = 'error' AND finished_at > now() - interval '1 hour'`)).rows[0]
  f.gauge('scanoria_ai_tasks_failed_1h', 'AI tasks failed during the last hour', failed?.n ?? 0)
  const calls = (await db.query<{ outcome: string, n: number }>(
    `SELECT outcome, count(*)::int AS n FROM ai_calls WHERE at > now() - interval '1 hour' GROUP BY outcome`)).rows
  f.gauge('scanoria_ai_calls_1h', 'Calls to the external Ollama server during the last hour, by outcome',
    ['ok', 'invalid-output', 'timeout', 'error', 'circuit-open'].map(o => ({ labels: { outcome: o }, value: calls.find(r => r.outcome === o)?.n ?? 0 })))
  // Même règle que la page du connecteur (ai/queue.ts, serverStateFromCalls) : un serveur lent n'ouvre pas le disjoncteur.
  const recent = (await db.query<{ outcome: string, at: Date }>(`SELECT outcome, at FROM ai_calls ORDER BY at DESC, id DESC LIMIT 20`)).rows
  const state = serverStateFromCalls(recent)
  const open = state === 'open'
  f.gauge('scanoria_ai_circuit_open', 'Circuit breaker towards the AI server open (1) or closed (0)', open ? 1 : 0)
  f.gauge('scanoria_ai_server_slow', 'AI server answering but slower than the task time limit (1) or not (0)', state === 'slow' ? 1 : 0)
}

const dastPart: Part = async (db, f) => {
  const rows = (await db.query<{ mode: string, n: number }>(`SELECT mode, count(*)::int AS n FROM dast_targets WHERE state = 'active' GROUP BY mode`)).rows
  f.gauge('scanoria_dast_targets_active', 'Declared and active DAST targets, by mode', ['passive', 'active'].map(m => ({ labels: { mode: m }, value: rows.find(r => r.mode === m)?.n ?? 0 })))
}

const notifyPart: Part = async (db, f) => {
  const rows = (await db.query<{ status: string, n: number }>(
    `SELECT status, count(*)::int AS n FROM notification_deliveries WHERE status IN ('pending', 'failed')
        OR (status = 'dead' AND created_at > now() - interval '24 hours') GROUP BY status`)).rows
  f.gauge('scanoria_notification_deliveries', 'Notification deliveries waiting, retrying, or abandoned during the last 24 hours',
    ['pending', 'failed', 'dead'].map(s => ({ labels: { status: s }, value: rows.find(r => r.status === s)?.n ?? 0 })))
}

export const DB_PARTS: [string, Part][] = [
  ['scans', scansPart], ['findings', findingsPart], ['backups', backupsPart], ['sessions', sessionsPart],
  ['ai', aiPart], ['dast', dastPart], ['notify', notifyPart],
]

/** Un relevé complet, rendu au format texte. */
export async function collectMetrics(db: Queryable, sources: CollectSources = defaultSources): Promise<string> {
  const started = sources.now()
  const f = new Families()
  f.gauge('scanoria_up', 'The console answers', 1)
  try {
    f.gauge('scanoria_info', 'Appliance version (always 1)', [{ labels: { version: (await sources.version()).replace(/[^0-9A-Za-z.+-]/g, '').slice(0, 40) }, value: 1 }])
  }
  catch {
    f.errors += 1
  }
  try {
    fromState(f, await sources.state(), started)
  }
  catch {
    f.errors += 1
  }
  try {
    fromModules(f, await sources.modules(), started)
  }
  catch {
    f.errors += 1
  }
  for (const [name, part] of DB_PARTS) {
    const before = f.list.length
    try {
      await part(db, f, started)
    }
    catch (err) {
      f.list.splice(before)
      f.errors += 1
      console.error(`[metrics] ${name}: ${(err as Error).message}`)
    }
  }
  f.gauge('scanoria_metrics_collect_errors', 'Parts of this scrape that could not be collected', f.errors)
  f.gauge('scanoria_metrics_collect_duration_seconds', 'Time spent collecting this scrape', (sources.now() - started) / 1000)
  return renderMetrics(f.list)
}

// ---- cache et borne de temps ------------------------------------------------------------

let cached: { at: number, body: string } | null = null
let inflight: Promise<string> | null = null

export function clearMetricsCache(): void {
  cached = null
  inflight = null
}

/** Relevé servi depuis le cache s'il a moins de CACHE_MS ; null si le relevé dépasse la borne et qu'aucun n'existe. */
export async function cachedMetrics(db: Queryable, sources: CollectSources = defaultSources, timeoutMs = COLLECT_TIMEOUT_MS): Promise<string | null> {
  const now = sources.now()
  if (cached && now - cached.at < CACHE_MS) return cached.body
  if (!inflight) {
    inflight = collectMetrics(db, sources).then((body) => {
      cached = { at: sources.now(), body }
      return body
    }).finally(() => {
      inflight = null
    })
  }
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), timeoutMs)
  })
  try {
    const body = await Promise.race([inflight, timeout])
    return body ?? cached?.body ?? null
  }
  catch {
    return cached?.body ?? null
  }
  finally {
    clearTimeout(timer)
  }
}
