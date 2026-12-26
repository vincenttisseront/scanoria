// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Planification des projets, appelée par scanoria-worker (chantier C) environ
// chaque minute : runProjectSchedules(db, now, enqueueScan). Un cycle :
// 1. découvre les dépôts des forges dont la découverte est due (chaque heure) ;
// 2. détecte le contenu des projets qui n'ont pas encore de détection (F1) ;
// 3. on-commit (défaut) : interroge le dernier commit de chaque branche suivie,
//    au plus toutes les 5 minutes par projet, et demande une analyse si ce
//    commit n'a pas encore été analysé sur cette branche ;
// 4. daily : une analyse par jour et par branche, à une heure étalée de façon
//    déterministe par projet (aussi pour un dépôt sans accès à l'API de sa
//    forge, qui ne peut pas être interrogé à chaque commit) ; une branche dont
//    le commit a déjà été analysé n'est pas réanalysée (unchanged.ts).
// Le cycle ne lève jamais : chaque erreur est comptée et le cycle continue.

import { createHash } from 'node:crypto'
import type pg from 'pg'
import type { Queryable } from '../utils/db'
import type { ScanTrigger } from '#shared/analysis'
import { ForgeError } from '../forges/http'
import { discoverForge, dueForges } from './discover'
import { runCiIntegration } from '../ci/integration'
import { nightlyFullScans, pollPullRequests } from '../forges/poll'
import { pollReleases } from '../release/poll'
import { forgeAlertsPass } from '../forges/alerts'
import { exploitPass } from '../online/exploits'
import { monitorPass } from '../online/monitor'
import { certificatePass } from '../online/tls'
import { getProject, projectClient, refreshDetection, type ProjectRow } from './service'
import { branchState, logSkipped } from './unchanged'

/** Base passée à enqueueScan : un pool (il ouvre sa propre transaction). */
export type ScheduleDb = Queryable & Pick<pg.Pool, 'connect'>

/** Contrat 4 (chantier C) : webui/server/scans/enqueue.ts. */
export type EnqueueScan = (db: ScheduleDb, input: {
  projectId: string
  ref: string
  commit?: string | null
  trigger: ScanTrigger | 'dast'
  profileSlug?: string | null
  requestedBy?: number | null
  dast?: { targetId: string, mode: 'passive', cves?: string[] } | null
}) => Promise<{ scanId: string, number: number }>

export interface ScheduleResult {
  discovered: number
  detected: number
  enqueued: number
  /** Analyses planifiées non lancées : branche inchangée depuis sa dernière analyse. */
  skipped: number
  errors: number
}

export const POLL_INTERVAL_MS = 5 * 60 * 1000
const DETECTIONS_PER_CYCLE = 10
const POLLS_PER_CYCLE = 50
const DETECTION_RETRY = '1 hour'

/** Minute du jour (UTC) de l'analyse quotidienne d'un projet : étalée et stable. */
export function dailySlotMinute(projectId: string): number {
  return createHash('sha256').update(projectId).digest().readUInt32BE(0) % 1440
}

/** Début du créneau quotidien en cours (le plus récent ≤ now). */
export function currentDailySlot(projectId: string, now: Date): Date {
  const day = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())
  const slot = new Date(day + dailySlotMinute(projectId) * 60_000)
  return slot <= now ? slot : new Date(slot.getTime() - 86_400_000)
}

function branchesOf(p: Pick<ProjectRow, 'tracked_branches' | 'default_branch'>): string[] {
  const list = p.tracked_branches.length ? p.tracked_branches : (p.default_branch ? [p.default_branch] : [])
  return [...new Set(list)].slice(0, 20)
}

async function lastScannedCommit(db: Queryable, projectId: string, ref: string): Promise<string | null> {
  const { rows } = await db.query<{ commit_sha: string | null }>(
    `SELECT commit_sha FROM scans WHERE project_id = $1 AND ref = $2 AND status <> 'cancelled'
      ORDER BY queued_at DESC LIMIT 1`,
    [projectId, ref],
  )
  return rows[0]?.commit_sha ?? null
}

/** Réserve l'interrogation d'un projet (atomique : deux workers ne la font pas deux fois). */
async function claimPoll(db: Queryable, projectId: string, now: Date): Promise<boolean> {
  const res = await db.query(
    `UPDATE projects SET last_polled_at = $2
      WHERE id = $1 AND (last_polled_at IS NULL OR last_polled_at <= $2::timestamptz - interval '5 minutes')`,
    [projectId, now.toISOString()],
  )
  return (res.rowCount ?? 0) > 0
}

async function pollOnCommit(db: ScheduleDb, p: ProjectRow, now: Date, enqueue: EnqueueScan): Promise<{ enqueued: number, polled: boolean, failed: number }> {
  const access = await projectClient(db, p)
  if (!access) return { enqueued: 0, polled: false, failed: 0 }
  if (!(await claimPoll(db, p.id, now))) return { enqueued: 0, polled: true, failed: 0 }
  let enqueued = 0
  let failed = 0
  for (const branch of branchesOf(p)) {
    // Une branche supprimée sur la forge ne bloque pas les autres.
    let commit: string
    try {
      commit = await access.client.latestCommit(access.fullName, branch)
    }
    catch (err) {
      if (!(err instanceof ForgeError) || err.code !== 'E_FORGE_NOT_FOUND') throw err
      failed++
      continue
    }
    if (branch === p.default_branch && commit !== p.last_commit) {
      await db.query(`UPDATE projects SET last_commit = $2 WHERE id = $1`, [p.id, commit])
    }
    if ((await lastScannedCommit(db, p.id, branch)) === commit) continue
    await enqueue(db, { projectId: p.id, ref: branch, commit, trigger: 'commit' })
    enqueued++
  }
  return { enqueued, polled: true, failed }
}

/** Créneaux quotidiens déjà traités (projet → début du créneau) : sans base, perdus au redémarrage (une interrogation de plus). */
const dailyDone = new Map<string, number>()

/** Tests : oublie les créneaux traités. */
export function resetDailySlots(): void {
  dailyDone.clear()
}

async function runDaily(db: ScheduleDb, p: ProjectRow, now: Date, enqueue: EnqueueScan): Promise<{ enqueued: number, skipped: number, failed: number }> {
  const none = { enqueued: 0, skipped: 0, failed: 0 }
  if (!(await claimPoll(db, p.id, now))) return none
  const slot = currentDailySlot(p.id, now)
  // Créneau déjà traité par ce worker (analyses lancées ou sautées car rien n'a changé).
  if (dailyDone.get(p.id) === slot.getTime()) return none
  const { rows } = await db.query<{ n: string }>(
    `SELECT count(*) AS n FROM scans WHERE project_id = $1 AND trigger = 'schedule' AND queued_at >= $2`,
    [p.id, slot.toISOString()],
  )
  if (Number(rows[0]?.n ?? 0) > 0) return none
  if (p.source_kind === 'archive') {
    if (!p.upload_id) return none
    await enqueue(db, { projectId: p.id, ref: 'archive', trigger: 'schedule' })
    return { ...none, enqueued: 1 }
  }
  const out = { ...none }
  for (const ref of branchesOf(p)) {
    // Une branche en erreur ne fait perdre ni les autres ni le créneau (nouvel essai au passage suivant).
    try {
      // Planification intelligente : une branche inchangée depuis sa dernière analyse n'est pas réanalysée.
      const state = await branchState(db, p, ref, now)
      if (state.commit && ref === p.default_branch && state.commit !== p.last_commit) {
        await db.query(`UPDATE projects SET last_commit = $2 WHERE id = $1`, [p.id, state.commit])
      }
      if (state.unchanged) {
        logSkipped('daily', p.id, ref, state)
        out.skipped++
        continue
      }
      await enqueue(db, { projectId: p.id, ref, trigger: 'schedule', ...(state.commit ? { commit: state.commit } : {}) })
      out.enqueued++
    }
    catch (err) {
      out.failed++
      if (!(err instanceof ForgeError)) console.error('[schedule] project', p.id, ref, (err as Error)?.message)
    }
  }
  // Rien d'enqueued et une erreur : le comptage ci-dessus ne protège pas le créneau, on retente.
  if (!out.failed || out.enqueued) dailyDone.set(p.id, slot.getTime())
  return out
}

export async function runProjectSchedules(db: ScheduleDb, now: Date, enqueue: EnqueueScan): Promise<ScheduleResult> {
  const result: ScheduleResult = { discovered: 0, detected: 0, enqueued: 0, skipped: 0, errors: 0 }

  for (const forge of await dueForges(db, now).catch(() => [])) {
    const r = await discoverForge(db, forge).catch(() => null)
    if (!r || r.error) result.errors++
    else result.discovered += r.created.length
  }

  const { rows: toDetect } = await db.query<{ id: string }>(
    `SELECT id::text FROM projects
      WHERE archived_at IS NULL AND suspended_at IS NULL AND source_kind = 'git'
        AND (detection IS NULL OR (detection ? 'error' AND (detection->>'analyzed_at')::timestamptz <= $1::timestamptz - interval '${DETECTION_RETRY}'))
      ORDER BY created_at LIMIT ${DETECTIONS_PER_CYCLE}`,
    [now.toISOString()],
  )
  for (const { id } of toDetect) {
    const p = await getProject(db, id)
    if (!p) continue
    const updated = await refreshDetection(db, p, now).catch(() => null)
    if (updated?.detection && !('error' in updated.detection)) result.detected++
    else result.errors++
  }

  // J2 (0.8) : PR d'intégration des dépôts détectés, suivi des PR ouvertes.
  const integ = await runCiIntegration(db).catch(() => ({ errors: 1 }))
  result.errors += integ.errors

  const { rows: due } = await db.query<{ id: string }>(
    `SELECT id::text FROM projects
      WHERE archived_at IS NULL AND suspended_at IS NULL AND schedule <> 'none'
        AND (last_polled_at IS NULL OR last_polled_at <= $1::timestamptz - interval '5 minutes')
      ORDER BY last_polled_at NULLS FIRST, created_at LIMIT ${POLLS_PER_CYCLE}`,
    [now.toISOString()],
  )
  for (const { id } of due) {
    const p = await getProject(db, id)
    if (!p) continue
    try {
      if (p.schedule === 'on-commit' && p.source_kind === 'git') {
        const r = await pollOnCommit(db, p, now, enqueue)
        if (r.polled) {
          result.enqueued += r.enqueued
          result.errors += r.failed
          continue
        }
      }
      // daily, ou on-commit sans accès à l'API de la forge (URL libre).
      const d = await runDaily(db, p, now, enqueue)
      result.enqueued += d.enqueued
      result.skipped += d.skipped
      result.errors += d.failed
    }
    catch (err) {
      result.errors++
      if (!(err instanceof ForgeError)) console.error('[schedule] project', p.id, (err as Error)?.message)
    }
  }
  // 0.7 (D, J1, G18) : mode tiré des PR et analyse complète nocturne ; ne lève jamais.
  const pr = await pollPullRequests(db, now).catch(() => null)
  if (pr) {
    result.enqueued += pr.scans
    result.errors += pr.errors
  }
  const nightly = await nightlyFullScans(db, now).catch(() => ({ enqueued: 0, skipped: 0 }))
  result.enqueued += nightly.enqueued
  result.skipped += nightly.skipped
  // 0.8 (A, § 7.2) : mode tiré des releases (tags et pré-versions) ; ne lève jamais.
  // Ses erreurs (forge injoignable, tags illisibles) sont journalisées et retentées avec recul.
  const rel = await pollReleases(db, now).catch(() => null)
  if (rel) result.enqueued += rel.scans
  // 1.6.2 (T2) : test hebdomadaire des applications en ligne, une à la fois ; ne lève jamais.
  const online = await monitorPass(db, now, enqueue).catch(() => ({ enqueued: 0, errors: 1 }))
  result.enqueued += online.enqueued
  result.errors += online.errors
  // 1.6.17 (T10) : faille exploitée signalée par la veille, vérifiée aussitôt sur les applications du projet.
  const exploits = await exploitPass(db, now, enqueue).catch(() => ({ enqueued: 0, errors: 1 }))
  result.enqueued += exploits.enqueued
  result.errors += exploits.errors
  // 1.6.11 (T8) : certificat d'une application en ligne proche de son échéance ; un message par seuil.
  result.errors += await certificatePass(db, now).then(() => 0, () => 1)
  // 1.3.5 (W11) : alertes de sécurité des forges, lecture seule, 6 h par projet au plus ; ne lève jamais.
  const alerts = await forgeAlertsPass(db, now).catch(() => null)
  if (alerts) result.errors += alerts.errors
  return result
}
