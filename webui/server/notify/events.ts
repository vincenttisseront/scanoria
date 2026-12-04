// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : points d'appel de notify (contrat 43) dans le code existant.
// - notifyScan (scan.ts) : fin de chaque analyse ;
// - registerNotifyListeners : verdict de release (contrat 40) ;
// - notifyTick : relevé périodique de ce qui n'a pas d'événement propre
//   (demande et échéance d'exception F5, relance des secrets non révoqués F7,
//   déploiement en échec J11, module vulnérable F19, base trop ancienne § 9,
//   alerte de santé). La clé de déduplication garantit un seul envoi par
//   fait ; une relance (secret, alerte) porte la semaine ou le jour dans sa clé.
// Aucun de ces appels ne lève : une notification ne bloque jamais le reste.

import type { Queryable } from '../utils/db'
import { getConfig } from '../utils/config'
import { readPublishedState } from '../utils/appliance'
import { readModulesState, type FeedStatus, type ModuleOperation } from '../utils/catalog'
import { stateAlertKeys } from '../ai/appliance'
import { onReleaseVerdict } from '../release/events'
import { EXPIRY_NOTICE_DAYS } from '../findings/exceptions'
import { applyDefaultSubscriptions } from './channels'
import { notify } from './index'
import { projectOf } from './scan'

/** Relance d'un secret encore à révoquer : au-delà de 7 jours, une fois par semaine (F7). */
export const UNREVOKED_AFTER_DAYS = 7
/** Âge d'une base au-delà duquel elle est signalée (§ 9). */
export const FEED_STALE_DAYS = 7

let unregister: (() => void) | null = null

/** Verdict de release (contrat 40) : release.verdict, quel que soit le verdict. */
export function registerNotifyListeners(): void {
  if (unregister) return
  unregister = onReleaseVerdict(async (db, ev) => {
    try {
      const r = (await db.query<{ number: number, ref: string, slug: string, name: string, tag: string | null }>(
        `SELECT s.number, s.ref, p.slug, p.name, rr.tag FROM scans s JOIN projects p ON p.id = s.project_id
           LEFT JOIN release_reports rr ON rr.scan_id = s.id WHERE s.id = $1`, [ev.scanId])).rows[0]
      if (!r) return
      await notify(db, {
        event: 'release.verdict', projectId: ev.projectId, dedupKey: `release.verdict:${ev.scanId}`,
        data: {
          project: { id: ev.projectId, slug: r.slug, name: r.name },
          scan: { id: ev.scanId, number: r.number, ref: r.ref, verdict: ev.verdict },
          facts: { tag: r.tag ?? r.ref, signed_report: ev.reportSha256 ? ev.reportSha256.slice(0, 16) : null },
          link: `/releases/${ev.scanId}`,
        },
      })
    }
    catch (err) {
      console.error(`[notify] release ${ev.scanId}: ${(err as Error).message}`)
    }
  })
}

export function unregisterNotifyListeners(): void {
  unregister?.()
  unregister = null
}

function isoWeek(d: Date): string {
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()))
  const day = t.getUTCDay() || 7
  t.setUTCDate(t.getUTCDate() + 4 - day)
  const year = t.getUTCFullYear()
  const week = Math.ceil(((t.getTime() - Date.UTC(year, 0, 1)) / 86_400_000 + 1) / 7)
  return `${year}-W${String(week).padStart(2, '0')}`
}

async function exceptionsTick(db: Queryable): Promise<void> {
  const req = await db.query<{ id: string, kind: string, expires_on: string, created_at: Date, project_id: string, slug: string, name: string, requester: string | null }>(
    `SELECT e.id::text, e.kind, to_char(e.expires_on, 'YYYY-MM-DD') AS expires_on, e.created_at, p.id::text AS project_id, p.slug, p.name,
            COALESCE(u.username, e.requester_label) AS requester
       FROM exceptions e JOIN projects p ON p.id = e.project_id LEFT JOIN users u ON u.id = e.created_by
      WHERE e.status = 'requested' AND e.revoked_at IS NULL AND e.created_at > now() - interval '1 day' LIMIT 200`)
  for (const e of req.rows) {
    await notify(db, {
      event: 'exception.requested', projectId: e.project_id, dedupKey: `exception.requested:${e.id}`, occurredAt: e.created_at,
      data: { project: projectOf(e), facts: { kind: e.kind, until: e.expires_on, requested_by: e.requester }, link: '/findings/approvals' },
    })
  }
  const exp = await db.query<{ id: string, kind: string, expires_on: string, project_id: string, slug: string, name: string }>(
    `SELECT e.id::text, e.kind, to_char(e.expires_on, 'YYYY-MM-DD') AS expires_on, p.id::text AS project_id, p.slug, p.name
       FROM exceptions e JOIN projects p ON p.id = e.project_id
      WHERE e.status = 'approved' AND e.revoked_at IS NULL AND e.expires_on >= current_date
        AND e.expires_on <= current_date + $1::int LIMIT 500`, [EXPIRY_NOTICE_DAYS])
  for (const e of exp.rows) {
    await notify(db, {
      event: 'exception.expiring', projectId: e.project_id, dedupKey: `exception.expiring:${e.id}:${e.expires_on}`,
      data: { project: projectOf(e), facts: { kind: e.kind, until: e.expires_on }, link: '/findings/exceptions' },
    })
  }
}

async function secretsTick(db: Queryable, now: Date): Promise<void> {
  const { rows } = await db.query<{ id: string, secret_type: string, tool: string, path: string | null, start_line: number | null, days: number, project_id: string, slug: string, name: string }>(
    `SELECT f.id::text, f.secret_type, f.tool, f.path, f.start_line, (current_date - f.created_at::date) AS days,
            p.id::text AS project_id, p.slug, p.name
       FROM findings f JOIN projects p ON p.id = f.project_id
      WHERE f.secret_state = 'to-revoke' AND f.status NOT IN ('fixed', 'false-positive') AND p.archived_at IS NULL
        AND f.created_at < now() - make_interval(days => $1) LIMIT 500`, [UNREVOKED_AFTER_DAYS])
  const week = isoWeek(now)
  for (const f of rows) {
    await notify(db, {
      event: 'secret.unrevoked', projectId: f.project_id, dedupKey: `secret.unrevoked:${f.id}:${week}`,
      data: {
        project: projectOf(f), facts: { pending_days: f.days },
        items: [{ kind: 'finding', id: f.id, label: `${f.secret_type} (${f.tool})`, detail: f.path ? `${f.path}${f.start_line ? `:${f.start_line}` : ''}` : undefined }],
        link: `/findings?project_id=${f.project_id}&secret=true`,
      },
    })
  }
}

async function deploymentsTick(db: Queryable): Promise<void> {
  const { rows } = await db.query<{ id: string, scan_id: string, error: string | null, finished_at: Date | null, target: string, number: number, ref: string, project_id: string, slug: string, name: string }>(
    `SELECT d.id::text, d.scan_id::text, d.error, COALESCE(d.finished_at, d.created_at) AS finished_at, t.environment || ' (' || t.kind || ')' AS target,
            s.number, s.ref, p.id::text AS project_id, p.slug, p.name
       FROM deployments d JOIN deploy_targets t ON t.id = d.target_id JOIN scans s ON s.id = d.scan_id JOIN projects p ON p.id = s.project_id
      WHERE d.status = 'failed' AND COALESCE(d.finished_at, d.created_at) > now() - interval '1 day' LIMIT 200`)
  for (const d of rows) {
    await notify(db, {
      event: 'deploy.failed', projectId: d.project_id, dedupKey: `deploy.failed:${d.id}`, occurredAt: d.finished_at ?? undefined,
      data: { project: projectOf(d), scan: { id: d.scan_id, number: d.number, ref: d.ref }, facts: { target: d.target, error: d.error ? d.error.slice(0, 200) : null }, link: `/projects/${d.project_id}` },
    })
  }
}

async function selfVulnsTick(db: Queryable): Promise<void> {
  const { rows } = await db.query<{ subject: string, vuln_id: string, purl: string, severity: string, fixed_version: string | null, update_available: boolean, first_seen: Date }>(
    `SELECT subject, vuln_id, purl, severity, fixed_version, update_available, first_seen FROM self_vulns
      WHERE resolved_at IS NULL AND severity IN ('critical', 'high') ORDER BY subject, vuln_id LIMIT 500`)
  for (const v of rows) {
    const subject = v.subject === 'console' ? 'console' : v.subject.slice('module:'.length)
    await notify(db, {
      event: 'module.vulnerable', dedupKey: `module.vulnerable:${v.subject}:${v.vuln_id}`.slice(0, 200), occurredAt: v.first_seen,
      data: {
        title: subject,
        facts: { update_available: v.update_available, fixed_version: v.fixed_version },
        items: [{ kind: 'vuln', label: `${v.vuln_id} · ${v.purl.slice(0, 150)}`, severity: v.severity }],
        link: v.subject === 'console' ? '/updates' : `/catalog/${subject}`,
      },
    })
  }
}

export function staleFeeds(feeds: FeedStatus[], now: number): FeedStatus[] {
  return feeds.filter((f) => {
    if (f.status === 'stale') return true
    const t = f.updated_at ? Date.parse(f.updated_at) : Number.NaN
    return f.status === 'ok' && Number.isFinite(t) && now - t > FEED_STALE_DAYS * 86_400_000
  })
}

/**
 * 1.1 : mises à jour de modules en échec des dernières 24 heures (demandées dans
 * la console ou automatiques), d'après les opérations publiées par le helper.
 * Faits simples : module, étape, code (jamais le message, qui peut nommer un chemin).
 */
export function failedModuleUpdates(ops: ModuleOperation[], now: number) {
  return ops.flatMap((o) => {
    const at = o.finished_at ? Date.parse(o.finished_at) : Number.NaN
    if (o.kind !== 'update' || o.result !== 'failed' || !Number.isFinite(at) || now - at > 86_400_000) return []
    const code = [...(o.log ?? [])].reverse().find(l => l.event === 'failed')?.code ?? null
    return [{ id: o.id, module: o.module ?? null, step: o.step ?? null, code, finished_at: o.finished_at! }]
  })
}

async function stateTick(db: Queryable, now: Date): Promise<void> {
  const cfg = getConfig()
  const modules = await readModulesState(cfg.modulesStateFile).catch(() => null)
  for (const f of staleFeeds(modules?.feeds ?? [], now.getTime())) {
    await notify(db, {
      event: 'feed.stale', dedupKey: `feed.stale:${f.id}:${f.updated_at ?? 'never'}`,
      data: { title: f.id, facts: { updated_at: f.updated_at ?? null, status: f.status }, link: '/catalog' },
    })
  }
  for (const u of failedModuleUpdates(modules?.operations ?? [], now.getTime())) {
    await notify(db, {
      event: 'module.update-failed', dedupKey: `module.update-failed:${u.id}`, occurredAt: new Date(u.finished_at),
      data: { title: u.module ?? 'module', facts: { module: u.module, step: u.step, code: u.code }, link: '/catalog/updates' },
    })
  }
  const published = await readPublishedState(cfg.stateFile).catch(() => null)
  const state = (published?.state ?? null) as Record<string, unknown> | null
  const day = now.toISOString().slice(0, 10)
  for (const key of stateAlertKeys(state)) {
    await notify(db, { event: 'appliance.alert', dedupKey: `appliance.alert:${key}:${day}`.slice(0, 200), data: { title: key, link: '/system' } })
  }
}

/** Relevé périodique (environ chaque minute) ; chaque partie est indépendante. */
export async function notifyTick(db: Queryable, now = new Date()): Promise<void> {
  const parts: [string, () => Promise<unknown>][] = [
    ['defaults', () => applyDefaultSubscriptions(db)],
    ['exceptions', () => exceptionsTick(db)],
    ['secrets', () => secretsTick(db, now)],
    ['deployments', () => deploymentsTick(db)],
    ['self-vulns', () => selfVulnsTick(db)],
    ['state', () => stateTick(db, now)],
  ]
  // Aucun abonnement : rien à relever (la console sans canal ne fait aucune requête de plus).
  const subs = await db.query(`SELECT 1 FROM notification_subscriptions LIMIT 1`).catch(() => ({ rows: [] }))
  for (const [name, run] of parts) {
    if (name !== 'defaults' && !subs.rows.length) continue
    await run().catch((e: unknown) => console.error(`[notify] tick ${name}: ${(e as Error).message}`))
  }
}
