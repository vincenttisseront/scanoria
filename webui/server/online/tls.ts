// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T8 (1.6.11) : dernier relevé TLS et DNS d'une application en ligne, lecture DNS
// demandée au helper à chaque test (une par heure au plus), alerte avant l'échéance d'un certificat.

import type { Queryable } from '../utils/db'
import { submitRequest, type Requester } from '../utils/requests'
import { notify } from '../notify/index'
import { daysLeft, parseDns, parseTls, type DnsReport, type TlsReport } from '#shared/online-tls'

export const TLS_MODULE = 'sslyze'
const SYSTEM: Requester = { userId: 0, username: 'system' }
/** Une lecture DNS par application et par heure au plus. */
const DNS_EVERY_MS = 3_600_000
/** Messages envoyés à l'approche de l'échéance : un par seuil et par échéance. */
export const CERTIFICATE_THRESHOLDS = [30, 7, 0]

export type TlsView = TlsReport & { scan_id: string, scan_number: number, at: string }

/** Dernier relevé TLS ; null : jamais relevé. */
export async function lastTls(db: Queryable, targetId: string): Promise<TlsView | null> {
  const { rows } = await db.query<{ id: string, number: number, at: Date, data: unknown }>(
    `SELECT s.id::text, s.number, COALESCE(s.finished_at, s.queued_at) AS at, f.data
       FROM dast_facts f JOIN scans s ON s.id = f.scan_id
      WHERE s.dast_target_id = $1 AND f.kind = 'tls' ORDER BY s.queued_at DESC, s.number DESC LIMIT 1`, [targetId])
  const r = rows[0]
  const report = r ? parseTls(r.data) : null
  return r && report ? { ...report, scan_id: r.id, scan_number: r.number, at: r.at.toISOString() } : null
}

/** Dernière lecture DNS réussie par le helper root. */
export async function lastDns(db: Queryable, targetId: string): Promise<(DnsReport & { at: string }) | null> {
  const { rows } = await db.query<{ output: unknown, at: Date }>(
    `SELECT output, created_at AS at FROM helper_requests
      WHERE type = 'check-dast-dns' AND params->>'target_id' = $1 AND status = 'ok' ORDER BY created_at DESC LIMIT 1`, [targetId])
  const report = rows[0] ? parseDns(rows[0].output) : null
  return rows[0] && report ? { ...report, at: rows[0].at.toISOString() } : null
}

/** Demande la lecture DNS d'une application, sauf si une demande est récente. */
export async function requestDns(db: Queryable, requestsDir: string, targetId: string, now = new Date()): Promise<boolean> {
  const recent = await db.query(
    `SELECT 1 FROM helper_requests WHERE type = 'check-dast-dns' AND params->>'target_id' = $1 AND created_at > $2 LIMIT 1`,
    [targetId, new Date(now.getTime() - DNS_EVERY_MS).toISOString()])
  if (recent.rowCount) return false
  await submitRequest(db, requestsDir, 'check-dast-dns', { target_id: targetId }, SYSTEM, now)
  return true
}

/**
 * Certificats proches de leur échéance, d'après le dernier relevé de chaque
 * application active. Un message par seuil franchi ; un certificat renouvelé a
 * une autre échéance, donc repart de zéro.
 */
export async function certificatePass(db: Queryable, now = new Date()): Promise<number> {
  const { rows } = await db.query<{ target_id: string, name: string, project_id: string | null, at: Date, data: unknown }>(
    `SELECT DISTINCT ON (t.id) t.id::text AS target_id, t.name, t.project_id::text, COALESCE(s.finished_at, s.queued_at) AS at, f.data
       FROM dast_targets t JOIN scans s ON s.dast_target_id = t.id JOIN dast_facts f ON f.scan_id = s.id AND f.kind = 'tls'
      WHERE t.state = 'active' AND t.kind = 'permanent'
      ORDER BY t.id, s.queued_at DESC, s.number DESC`)
  let sent = 0
  for (const r of rows) {
    const report = parseTls(r.data)
    if (!report?.https || !report.certificate) continue
    const { expires_at } = report.certificate
    const left = daysLeft(expires_at, now.getTime())
    const threshold = CERTIFICATE_THRESHOLDS.filter(t => (t === 0 ? left < 0 : left <= t)).at(-1)
    if (threshold === undefined) continue
    await notify(db, {
      event: 'online.changed', projectId: r.project_id, dedupKey: `online.certificate:${r.target_id}:${expires_at}:${threshold}`,
      data: { title: r.name, items: [], link: `/applications/${r.target_id}?tab=checks`, facts: { application: r.name, certificate_until: expires_at.slice(0, 10), certificate_read: r.at.toISOString().slice(0, 10) } },
    })
    sent++
  }
  return sent
}
