// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Santé globale du tableau de bord : un seul état (bonne, à surveiller,
// critique), un score sur 100 et les raisons classées par poids, dont les
// trois premières sont affichées en tête de la console.
// - Sources déjà publiées ailleurs : état du service root (services, disques,
//   certificat, auto-test), état des modules et des bases, résultats ouverts
//   (même calcul que la page Résultats), dernier verdict de chaque projet
//   actif, dernière sauvegarde réussie.
// - Calcul pur (computeHealth) séparé de la collecte, pour être testé seul.
// - Indicatif : il ne bloque rien et n'entre dans aucun verdict.

import type { Queryable } from '../utils/db'
import { stateSection } from '../utils/appliance'
import type { ModulesState } from '../utils/catalog'
import { findingsSummary } from '../findings/triage'
import { getBackupSettings } from '../backup/backups'

export type HealthLevel = 'good' | 'warning' | 'critical'
export type HealthCheck = 'appliance' | 'services' | 'disks' | 'tls' | 'selftest' | 'findings' | 'secrets' | 'malicious' | 'gates' | 'feeds' | 'modules' | 'backups'

export interface HealthReason {
  code: string
  level: 'warning' | 'critical'
  weight: number
  params: Record<string, string | number>
  to: string
}

export interface HealthInput {
  now: number
  published: { available: boolean, reason?: string, state: Record<string, unknown> | null }
  modules: ModulesState | null
  findings: { critical: number, high: number, secrets: number, malicious: number }
  verdicts: { failed: number, inconclusive: number, projects: number }
  backup: { last_success_at: string | null, destinations: number, external?: boolean }
}

export interface HealthReport {
  level: HealthLevel
  score: number
  reasons: HealthReason[]
  checks: HealthCheck[]
  generated_at: string
}

const DAY = 86_400_000
const SERVICE_RE = /^[a-z0-9][a-z0-9@._-]{0,80}\.(service|timer|path)$/
const MODULE_ID_RE = /^[a-z0-9][a-z0-9-]{0,40}$/
const MOUNT_RE = /^\/[a-z0-9/_-]{0,40}$/
const BACKUP_MAX_AGE_DAYS = 2

const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
const list = (ids: string[]) => ids.slice(0, 3).join(', ') + (ids.length > 3 ? '…' : '')

export function computeHealth(input: HealthInput): HealthReport {
  const reasons: HealthReason[] = []
  const checks: HealthCheck[] = []
  const add = (level: HealthReason['level'], code: string, weight: number, to: string, params: HealthReason['params'] = {}) =>
    reasons.push({ code, level, weight, params, to })

  // --- Appliance (état publié par le service root) ---
  checks.push('appliance')
  const st = input.published.available ? input.published.state : null
  if (!st) {
    add('critical', 'state-unavailable', 30, '/system')
  }
  else {
    checks.push('services', 'disks', 'tls', 'selftest')
    const services = stateSection<Record<string, unknown>>(st, 'services') ?? {}
    const failed = Object.entries(services).filter(([k, v]) => SERVICE_RE.test(k) && v === 'failed').map(([k]) => k.replace(/\.(service|timer|path)$/, '')).sort((a, b) => a.localeCompare(b))
    if (failed.length) add('critical', 'services-failed', 25, '/system', { count: failed.length, names: list(failed) })

    const disks = (Array.isArray(st.disks) ? st.disks : []) as { mount?: unknown, size_mb?: unknown, avail_mb?: unknown }[]
    let worst: { mount: string, pct: number } | null = null
    for (const d of disks) {
      if (!d || typeof d !== 'object') continue
      if (typeof d.mount !== 'string' || !MOUNT_RE.test(d.mount) || num(d.size_mb) <= 0) continue
      const pct = Math.round((num(d.avail_mb) / num(d.size_mb)) * 100)
      if (!worst || pct < worst.pct) worst = { mount: d.mount, pct }
    }
    if (worst && worst.pct < 10) add('critical', 'disk-low', 20, '/system', { mount: worst.mount, pct: worst.pct })
    else if (worst && worst.pct < 20) add('warning', 'disk-low', 8, '/system', { mount: worst.mount, pct: worst.pct })

    const tls = stateSection<{ not_after?: string | null }>(st, 'tls')
    const end = tls?.not_after ? Date.parse(tls.not_after) : Number.NaN
    if (Number.isFinite(end)) {
      const days = Math.floor((end - input.now) / DAY)
      if (days < 0) add('critical', 'tls-expired', 25, '/system/tls')
      else if (days <= 14) add('warning', 'tls-expiring', 8, '/system/tls', { days })
    }

    const selftest = stateSection<{ status?: string }>(st, 'selftest')
    if (selftest?.status === 'fail') add('critical', 'selftest-fail', 15, '/system')
    else if (selftest?.status === 'warn') add('warning', 'selftest-warn', 5, '/system')
  }

  // --- Résultats ouverts des projets actifs ---
  checks.push('malicious', 'secrets', 'findings')
  const f = input.findings
  if (f.malicious > 0) add('critical', 'malicious', 30, '/findings?malicious=true', { count: f.malicious })
  if (f.secrets > 0) add('critical', 'secrets', 20, '/findings?secret=true', { count: f.secrets })
  if (f.critical > 0) add('critical', 'critical-findings', 15 + Math.min(10, f.critical), '/findings?severity=critical', { count: f.critical })
  if (f.high > 0) add('warning', 'high-findings', 4 + Math.min(6, Math.ceil(f.high / 5)), '/findings?severity=high', { count: f.high })

  // --- Dernier verdict de chaque projet actif ---
  if (input.verdicts.projects > 0) {
    checks.push('gates')
    if (input.verdicts.failed > 0) add('warning', 'gates-failed', 10, '/scans', { count: input.verdicts.failed, total: input.verdicts.projects })
    if (input.verdicts.inconclusive > 0) add('warning', 'gates-inconclusive', 6, '/scans', { count: input.verdicts.inconclusive, total: input.verdicts.projects })
  }

  // --- Bases et modules installés ---
  const m = input.modules
  if (!m) add('warning', 'modules-state-unavailable', 10, '/catalog')
  else {
    const feeds = m.feeds.filter(x => MODULE_ID_RE.test(x.id))
    if (feeds.length) {
      checks.push('feeds')
      const bad = feeds.filter(x => x.status !== 'ok').map(x => x.id).sort((a, b) => a.localeCompare(b))
      if (bad.length) add('warning', 'feeds-stale', 10, '/catalog', { count: bad.length, names: list(bad) })
    }
    const mods = m.modules.filter(x => MODULE_ID_RE.test(x.id) && x.enabled)
    if (mods.length) {
      checks.push('modules')
      const bad = mods.filter(x => x.status !== 'healthy').map(x => x.id).sort((a, b) => a.localeCompare(b))
      if (bad.length) add('warning', 'modules-unhealthy', 10, '/catalog', { count: bad.length, names: list(bad) })
    }
  }

  // --- Sauvegardes ---
  checks.push('backups')
  const last = input.backup.last_success_at ? Date.parse(input.backup.last_success_at) : Number.NaN
  // Appliance sauvegardée en externe (VM) sans destination : aucun avertissement.
  if (input.backup.destinations === 0) {
    if (!input.backup.external) add('warning', 'backup-none', 8, '/backups')
  }
  else if (!Number.isFinite(last)) add('warning', 'backup-never', 8, '/backups')
  else {
    const days = Math.floor((input.now - last) / DAY)
    if (days >= BACKUP_MAX_AGE_DAYS) add('warning', 'backup-old', 8, '/backups', { days })
  }

  reasons.sort((a, b) => (a.level === b.level ? 0 : a.level === 'critical' ? -1 : 1) || b.weight - a.weight || a.code.localeCompare(b.code))
  const level: HealthLevel = reasons.some(r => r.level === 'critical') ? 'critical' : reasons.length ? 'warning' : 'good'
  // Le score suit l'état : critique sous 50, à surveiller de 50 à 79, bonne à partir de 80.
  let score = Math.max(0, 100 - reasons.reduce((n, r) => n + r.weight, 0))
  if (level === 'critical') score = Math.min(score, 49)
  else if (level === 'warning') score = Math.min(Math.max(score, 50), 79)
  return { level, score, reasons, checks, generated_at: new Date(input.now).toISOString() }
}

export interface LastVerdict {
  project_id: string
  verdict: 'passed' | 'failed' | 'inconclusive'
  finished_at: string | null
}

/**
 * Dernier verdict rendu pour chaque projet actif (analyse terminée avec un
 * verdict). Une seule définition, lue par la santé globale et par la synthèse
 * du tableau de bord : leurs décomptes ne peuvent pas diverger.
 */
export async function lastVerdicts(db: Queryable): Promise<LastVerdict[]> {
  return (await db.query<LastVerdict>(
    `SELECT DISTINCT ON (s.project_id) s.project_id::text AS project_id, s.verdict,
            to_char(s.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at
       FROM scans s JOIN projects p ON p.id = s.project_id
      WHERE p.archived_at IS NULL AND s.status = 'done' AND s.verdict IS NOT NULL AND s.dast_cves IS NULL
      -- Un test d'application en ligne ne juge pas le code : il ne compte qu'à défaut d'analyse.
      ORDER BY s.project_id, (s.trigger = 'dast'), s.finished_at DESC NULLS LAST`)).rows
}

/** Collecte en base : résultats ouverts, derniers verdicts, dernière sauvegarde. */
export async function collectHealthCounts(db: Queryable): Promise<Pick<HealthInput, 'findings' | 'verdicts' | 'backup'>> {
  const summary = await findingsSummary(db)
  const findings = summary.reduce((acc, p) => ({
    critical: acc.critical + p.critical, high: acc.high + p.high,
    secrets: acc.secrets + p.secrets_to_revoke, malicious: acc.malicious + p.malicious,
  }), { critical: 0, high: 0, secrets: 0, malicious: 0 })
  const last = await lastVerdicts(db)
  const v = {
    failed: last.filter(l => l.verdict === 'failed').length,
    inconclusive: last.filter(l => l.verdict === 'inconclusive').length,
    projects: last.length,
  }
  const b = (await db.query<{ last: Date | null, destinations: number }>(
    `SELECT (SELECT max(r.finished_at) FROM backup_runs r JOIN backup_destinations d ON d.id = r.destination_id
              WHERE r.status = 'succeeded' AND d.enabled) AS last,
            (SELECT count(*)::int FROM backup_destinations WHERE enabled) AS destinations`)).rows[0]
  const { external } = await getBackupSettings(db)
  return {
    findings,
    verdicts: v,
    backup: { last_success_at: b?.last ? new Date(b.last).toISOString() : null, destinations: b?.destinations ?? 0, external },
  }
}
