// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Aides communes aux routes des tickets (0.9, chantier B) : acteur de l'audit,
// erreurs, et vues renvoyées à la console (jamais de jeton ni d'identifiant de
// secret).

import type { H3Event } from 'h3'
import type { Queryable } from '../utils/db'
import type { AuditActor } from '../utils/audit'
import { apiError, clientAddress } from '../utils/http'
import { EFFECTIVE_STATUS } from '../findings/triage'
import { projectTracker, TrackerError, type ProjectTracker, type TrackerRow } from './trackers'
import { findingTicket, type FindingTicket } from './sync'
import { meetsThreshold } from './ensure'

export function userActor(event: H3Event, user: { id: number, username: string }): AuditActor & { userId: number } {
  return { type: 'user', userId: user.id, username: user.username, ip: clientAddress(event) }
}

const TRACKER_STATUS: Record<TrackerError['code'], number> = { E_VALIDATION: 400, E_EXISTS: 409, E_NOT_FOUND: 404, E_PRECONDITION: 409 }

/** TrackerError → erreur d'API ; toute autre erreur remonte telle quelle. */
export async function trackerCall<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn()
  }
  catch (err) {
    if (err instanceof TrackerError) throw apiError(TRACKER_STATUS[err.code], err.code)
    throw err
  }
}

export function publicTracker(t: TrackerRow | null) {
  if (!t) return null
  const { credential_id, ...rest } = t
  return { ...rest, has_token: !!credential_id }
}

export interface ProjectTicketView {
  tracker: ReturnType<typeof publicTracker>
  automatic: boolean
  target: string | null
  status: ProjectTracker['status']
  min_severity: ProjectTracker['minSeverity']
  ai_opt_out: boolean
}

export async function projectTicketView(db: Queryable, projectId: string): Promise<ProjectTicketView> {
  const pt = await projectTracker(db, projectId)
  if (!pt) throw apiError(404, 'E_NOT_FOUND')
  return { tracker: publicTracker(pt.tracker), automatic: pt.automatic, target: pt.target, status: pt.status, min_severity: pt.minSeverity, ai_opt_out: pt.aiOptOut }
}

export interface FindingTicketView {
  ticket: FindingTicket | null
  /** Création possible maintenant par une personne (bouton de la console). */
  can_create: boolean
  /** Pourquoi aucun ticket n'est créé (ou ne le sera automatiquement). */
  reason: string | null
  /** Le ticket sera créé automatiquement (confirmé, au-dessus du seuil). */
  automatic: boolean
  project: ProjectTicketView
}

export async function findingTicketView(db: Queryable, findingId: string): Promise<FindingTicketView> {
  const r = await db.query<{ project_id: string, severity: string, status: string }>(
    `SELECT f.project_id::text, f.severity, ${EFFECTIVE_STATUS} AS status FROM findings f WHERE f.id = $1`, [findingId])
  const f = r.rows[0]
  if (!f) throw apiError(404, 'E_NOT_FOUND')
  const [ticket, project] = await Promise.all([findingTicket(db, findingId), projectTicketView(db, f.project_id)])
  let reason: string | null = null
  if (ticket) reason = null
  else if (f.status !== 'confirmed') reason = 'not-confirmed'
  else if (project.status !== 'ok') reason = project.status
  const automatic = !ticket && !reason && meetsThreshold(f.severity, project.min_severity)
  if (!ticket && !reason && !automatic) reason = 'below-threshold'
  return { ticket, can_create: !ticket && f.status === 'confirmed' && project.status === 'ok', reason, automatic, project }
}
