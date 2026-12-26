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
import { parseCves } from '#shared/online-cves'
import { changesOf } from './changes'
import { versionNews } from './version'

export async function monitoredTarget(db: Queryable, scanId: string): Promise<string | null> {
  const { rows } = await db.query<{ target_id: string }>('SELECT target_id::text FROM dast_monitor_runs WHERE scan_id = $1', [scanId])
  return rows[0]?.target_id ?? null
}

/** Accès du test, et celui du test de surveillance ou à la demande qui le précède. */
async function accessBeforeAndNow(db: Queryable, targetId: string, scanId: string): Promise<{ now: AccessState | null, before: AccessState | null }> {
  const { rows } = await db.query<{ id: string, states: AccessState[] }>(
    `SELECT s.id::text, array_agg(a.state) AS states FROM scans s JOIN dast_access a ON a.scan_id = s.id
      WHERE s.dast_target_id = $1 AND s.dast_cves IS NULL AND (s.queued_at, s.number) <= (SELECT queued_at, number FROM scans WHERE id = $2)
      GROUP BY s.id ORDER BY s.queued_at DESC, s.number DESC LIMIT 2`, [targetId, scanId])
  if (rows[0]?.id !== scanId) return { now: null, before: null }
  return { now: worstAccess(rows[0].states), before: rows[1] ? worstAccess(rows[1].states) : null }
}

/** 1.6.17 (T10) : application d'un contrôle ciblé ; null pour toute autre analyse. */
export async function targetedApplication(db: Queryable, scanId: string): Promise<string | null> {
  const { rows } = await db.query<{ id: string }>('SELECT dast_target_id::text AS id FROM scans WHERE id = $1 AND dast_cves IS NOT NULL AND dast_target_id IS NOT NULL', [scanId])
  return rows[0]?.id ?? null
}

/** Fin d'un contrôle ciblé : un message seulement si une faille exploitée a été vue, une fois par jour au plus pour les mêmes. */
export async function notifyExploits(db: Queryable, targetId: string, scanId: string, projectId: string, data: Pick<NotifyData, 'project' | 'scan'>): Promise<void> {
  const target = (await db.query<{ name: string }>('SELECT name FROM dast_targets WHERE id = $1', [targetId])).rows[0]
  const fact = (await db.query<{ data: unknown }>(`SELECT data FROM dast_facts WHERE scan_id = $1 AND kind = 'cves'`, [scanId])).rows[0]
  const found = parseCves(fact?.data)?.items.filter(i => i.state === 'found').map(i => i.cve) ?? []
  if (!target || !found.length) return
  const { rows } = await db.query<{ id: string, title: string, severity: string }>(
    `SELECT f.id::text, f.title, f.severity FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
      WHERE sf.scan_id = $1 AND f.category = 'dast' ORDER BY f.title LIMIT 20`, [scanId])
  await notify(db, {
    event: 'online.changed', projectId, dedupKey: `online.exploited:${targetId}:${new Date().toISOString().slice(0, 10)}:${found.join(',')}`.slice(0, 200),
    data: {
      ...data, title: target.name, link: `/applications/${targetId}`,
      items: rows.map(f => ({ kind: 'finding' as const, id: f.id, label: f.title.slice(0, 200), severity: f.severity })),
      facts: { application: target.name, online_exploited: found.slice(0, 10).join(', ') },
    },
  })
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
  // 1.6.18 (T9) : la version en ligne n'est plus celle que le gate a acceptée.
  const version = await versionNews(db, targetId, projectId, scanId)
  if (!lost && !news.length && !version) return
  const items: NotifyItem[] = news.slice(0, 20).map(f => ({
    kind: 'finding', id: f.id, label: f.title.slice(0, 200), severity: f.severity, ...(f.path ? { detail: f.path.slice(0, 200) } : {}),
  }))
  await notify(db, {
    event: 'online.changed', projectId, dedupKey: `online.changed:${scanId}`,
    data: {
      ...data, title: target.name, items, link: `/applications/${targetId}`,
      facts: { application: target.name, online_new: count, online_gone: changes.gone_total, ...(lost ? { online_access: now } : {}), ...(version ? { [`online_version_${version.state}`]: version.tag } : {}) },
    },
  })
}
