// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T2 (1.6.2) : fin d'un test de surveillance. Un seul message, et seulement s'il
// y a quelque chose de neuf : résultats apparus (au-dessus de « info »), ou
// application qui n'est pas atteinte alors qu'elle l'était au test d'avant, ou
// dès son premier test.
// Une application toujours bloquée ne le répète pas chaque semaine.

import type { Queryable } from '../utils/db'
import { notify, type NotifyData, type NotifyItem } from '../notify/index'
import { accessConclusive, worstAccess, type AccessState } from '#shared/online'
import { changesOf } from './changes'

export async function monitoredTarget(db: Queryable, scanId: string): Promise<string | null> {
  const { rows } = await db.query<{ target_id: string }>('SELECT target_id::text FROM dast_monitor_runs WHERE scan_id = $1', [scanId])
  return rows[0]?.target_id ?? null
}

/** Accès du test, et celui du test de surveillance ou à la demande qui le précède. */
async function accessBeforeAndNow(db: Queryable, targetId: string, scanId: string): Promise<{ now: AccessState | null, before: AccessState | null }> {
  const { rows } = await db.query<{ id: string, states: AccessState[] }>(
    `SELECT s.id::text, array_agg(a.state) AS states FROM scans s JOIN dast_access a ON a.scan_id = s.id
      WHERE s.dast_target_id = $1 AND (s.queued_at, s.number) <= (SELECT queued_at, number FROM scans WHERE id = $2)
      GROUP BY s.id ORDER BY s.queued_at DESC, s.number DESC LIMIT 2`, [targetId, scanId])
  if (rows[0]?.id !== scanId) return { now: null, before: null }
  return { now: worstAccess(rows[0].states), before: rows[1] ? worstAccess(rows[1].states) : null }
}

export async function notifyMonitoring(db: Queryable, targetId: string, scanId: string, projectId: string, data: Pick<NotifyData, 'project' | 'scan'>): Promise<void> {
  const target = (await db.query<{ name: string }>('SELECT name FROM dast_targets WHERE id = $1', [targetId])).rows[0]
  const changes = await changesOf(db, targetId, scanId)
  if (!target || !changes) return
  const { now, before } = await accessBeforeAndNow(db, targetId, scanId)
  const lost = now !== null && !accessConclusive(now) && (before === null || accessConclusive(before))
  const news = changes.introduced.filter(f => f.severity !== 'info')
  // Liste bornée, gravités les plus hautes d'abord : au-delà, le reste compte aussi.
  const count = news.length === changes.introduced.length ? changes.introduced_total : news.length
  if (!lost && !news.length) return
  const items: NotifyItem[] = news.slice(0, 20).map(f => ({
    kind: 'finding', id: f.id, label: f.title.slice(0, 200), severity: f.severity, ...(f.path ? { detail: f.path.slice(0, 200) } : {}),
  }))
  await notify(db, {
    event: 'online.changed', projectId, dedupKey: `online.changed:${scanId}`,
    data: {
      ...data, title: target.name, items, link: `/applications/${targetId}`,
      facts: { application: target.name, online_new: count, online_gone: changes.gone_total, ...(lost ? { online_access: now } : {}) },
    },
  })
}
