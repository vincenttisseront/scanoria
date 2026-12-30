// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T2 (1.6.2) : surveillance des applications en ligne. Chaque semaine, un test
// en lecture seule de chaque cible permanente, active et rattachée à un projet,
// même quand le code n'a pas changé. Appelée par la planification du worker
// (projects/schedule.ts) environ chaque minute :
// - départ dans la plage horaire de la cible (heure de l'appliance) ;
// - une seule application à la fois ;
// - un test récent, quel que soit son origine, compte : rien n'est relancé ;
// - jamais le mode actif, même sur une cible qui le permet.
// Une cible refusée ou une erreur ne lève jamais : la suivante est essayée.

import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { UUID_V4_RE } from '#shared/schemas'
import { MONITOR_DEFAULTS, type Monitoring, type MonitoringSettings } from '#shared/online'
import { DAST_PROFILE } from '../dast/scans'
import { DastError, assertHumanRole } from '../dast/targets'
import { installedDastModules } from '../dast/readiness'
import type { EnqueueScan, ScheduleDb } from '../projects/schedule'

/** Six jours et demi : le test de la semaine suivante retombe dans la même plage. */
export const MONITOR_INTERVAL_MS = 6.5 * 86_400_000

/** L'heure est-elle dans la plage de départ ? La plage peut passer minuit ; deux heures égales : toujours. */
export function inWindow(hour: number, from: number, to: number): boolean {
  if (from === to) return true
  return from < to ? hour >= from && hour < to : hour >= from || hour < to
}

/** Prochain départ possible à partir d'une date : elle-même si elle est dans la plage, sinon la prochaine ouverture. */
export function nextStart(at: Date, from: number, to: number): Date {
  if (inWindow(at.getHours(), from, to)) return at
  const next = new Date(at)
  next.setHours(from, 0, 0, 0)
  if (next <= at) next.setDate(next.getDate() + 1)
  return next
}

interface DueRow { id: string, project_id: string, default_branch: string | null }

/** Cibles refusées au départ : réessayées une heure plus tard, pas à chaque passage. */
const RETRY_MS = 3_600_000
const retryAt = new Map<string, number>()

/** Cibles surveillées, dans leur plage, dont le dernier test date d'assez longtemps, la plus en retard d'abord. */
async function dueTargets(db: Queryable, now: Date): Promise<DueRow[]> {
  const { rows } = await db.query<DueRow>(
    `SELECT t.id::text, t.project_id::text, p.default_branch
       FROM dast_targets t
       JOIN projects p ON p.id = t.project_id AND p.archived_at IS NULL AND p.suspended_at IS NULL
       LEFT JOIN dast_monitoring m ON m.target_id = t.id
      CROSS JOIN LATERAL (SELECT COALESCE(m.hour_from, $2::int) AS a, COALESCE(m.hour_to, $3::int) AS z) w
       LEFT JOIN LATERAL (SELECT max(s.queued_at) AS last FROM scans s WHERE s.dast_target_id = t.id AND s.dast_cves IS NULL) l ON true
      WHERE t.kind = 'permanent' AND t.state = 'active' AND t.addresses <> '{}' AND COALESCE(m.enabled, true) AND NOT (t.llm_app AND p.ai_opt_out)
        AND (l.last IS NULL OR l.last <= $1) AND t.id <> ALL($5::uuid[])
        AND CASE WHEN w.a = w.z THEN true WHEN w.a < w.z THEN $4::int >= w.a AND $4::int < w.z ELSE $4::int >= w.a OR $4::int < w.z END
      ORDER BY l.last NULLS FIRST, t.id LIMIT 10`,
    [new Date(now.getTime() - MONITOR_INTERVAL_MS).toISOString(), MONITOR_DEFAULTS.hour_from, MONITOR_DEFAULTS.hour_to, now.getHours(),
      [...retryAt].filter(([, at]) => at > now.getTime()).map(([id]) => id)])
  return rows
}

/** Un passage : au plus un test lancé. */
export async function monitorPass(db: ScheduleDb, now: Date, enqueue: EnqueueScan, modules = installedDastModules): Promise<{ enqueued: number, errors: number }> {
  const busy = await db.query(
    `SELECT 1 FROM dast_monitor_runs r JOIN scans s ON s.id = r.scan_id
      WHERE s.status IN ('queued', 'dispatched', 'running', 'ingesting') LIMIT 1`)
  if (busy.rowCount) return { enqueued: 0, errors: 0 }
  const due = await dueTargets(db, now)
  // Sans outil DAST en lecture seule, un test ne dirait rien.
  if (!due.length || !(await modules()).some(m => !m.constraints)) return { enqueued: 0, errors: 0 }
  const out = { enqueued: 0, errors: 0 }
  for (const t of due) {
    let scanId: string
    try {
      scanId = (await enqueue(db, {
        projectId: t.project_id, ref: t.default_branch ?? 'main', trigger: 'dast', profileSlug: DAST_PROFILE,
        dast: { targetId: t.id, mode: 'passive' },
      })).scanId
    }
    catch (err) {
      out.errors++
      retryAt.set(t.id, now.getTime() + RETRY_MS)
      console.error('[online] monitoring', t.id, (err as Error).message)
      continue
    }
    // Test lancé : on s'arrête là, même si la marque ci-dessous échouait.
    retryAt.delete(t.id)
    out.enqueued++
    await db.query('INSERT INTO dast_monitor_runs (scan_id, target_id) VALUES ($1, $2) ON CONFLICT DO NOTHING', [scanId, t.id])
    return out
  }
  return out
}

interface SettingsRow extends MonitoringSettings { kind: string, state: string, project_id: string | null, no_send: boolean, last: Date | null }

/** Réglage et prochain départ d'une application ; next_at null : aucune surveillance, avec sa raison. */
export async function monitoringOf(db: Queryable, targetId: string, now = new Date()): Promise<Monitoring | null> {
  if (!UUID_V4_RE.test(targetId)) return null
  const { rows } = await db.query<SettingsRow>(
    `SELECT COALESCE(m.enabled, true) AS enabled, COALESCE(m.hour_from, $2)::int AS hour_from, COALESCE(m.hour_to, $3)::int AS hour_to,
            t.kind, t.state, t.project_id::text, (t.llm_app AND COALESCE(p.ai_opt_out, false)) AS no_send,
            (SELECT max(s.queued_at) FROM scans s WHERE s.dast_target_id = t.id AND s.dast_cves IS NULL) AS last
       FROM dast_targets t LEFT JOIN dast_monitoring m ON m.target_id = t.id LEFT JOIN projects p ON p.id = t.project_id
      WHERE t.id = $1 AND t.state <> 'removed'`,
    [targetId, MONITOR_DEFAULTS.hour_from, MONITOR_DEFAULTS.hour_to])
  const r = rows[0]
  if (!r) return null
  const settings = { enabled: r.enabled, hour_from: r.hour_from, hour_to: r.hour_to }
  let reason: Monitoring['reason'] = null
  if (r.kind !== 'permanent') reason = 'ephemeral'
  else if (!r.project_id) reason = 'no-project'
  else if (r.state !== 'active') reason = 'target-inactive'
  else if (r.no_send) reason = 'no-send'
  else if (!r.enabled) reason = 'disabled'
  if (reason) return { ...settings, reason, next_at: null }
  const earliest = new Date(Math.max(now.getTime(), r.last ? r.last.getTime() + MONITOR_INTERVAL_MS : 0))
  return { ...settings, reason: null, next_at: nextStart(earliest, r.hour_from, r.hour_to).toISOString() }
}

/** Réglage changé par une personne operator ou admin, tracé dans l'audit. */
export async function setMonitoring(db: Queryable, targetId: string, input: MonitoringSettings, actor: AuditActor): Promise<Monitoring> {
  const person = await assertHumanRole(db, actor.userId, 'operator')
  const before = await monitoringOf(db, targetId)
  if (!before) throw new DastError('E_NOT_FOUND')
  await db.query(
    `INSERT INTO dast_monitoring (target_id, enabled, hour_from, hour_to, updated_by) VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (target_id) DO UPDATE SET enabled = EXCLUDED.enabled, hour_from = EXCLUDED.hour_from, hour_to = EXCLUDED.hour_to,
       updated_by = EXCLUDED.updated_by, updated_at = now()`,
    [targetId, input.enabled, input.hour_from, input.hour_to, person.id])
  await writeAudit(db, {
    actor, action: 'dast.monitoring.update', outcome: 'success', targetType: 'dast-target', targetId,
    details: { ...input, previous: { enabled: before.enabled, hour_from: before.hour_from, hour_to: before.hour_to } },
  })
  return (await monitoringOf(db, targetId))!
}
