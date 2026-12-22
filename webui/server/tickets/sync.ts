// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H9 (0.9, chantier B) : passe périodique des tickets, bornée à chaque tour.
// 1. Création : résultats confirmés par une personne depuis la mise en
//    service du gestionnaire, à partir de la gravité minimale du projet
//    (ensureTicket : rattachement plutôt que doublon, I26).
// 2. Synchronisation des états par interrogation bornée (et tout de suite
//    sur un webhook « issues » de la forge, J1) :
//    - ticket fermé → analyse de vérification du projet (verify_scan_id) ; si
//      le résultat a disparu, il passe à « corrigé » par la règle normale de
//      l'analyse (jamais par le ticket) ; s'il est toujours là, un
//      commentaire le dit sur le ticket ;
//    - ticket rouvert → de nouveau suivi ;
// 3. Résultat corrigé par une analyse → commentaire sur le ticket, une seule
//    fois ; le ticket n'est JAMAIS fermé par l'appliance.
// Droit manquant : plus aucune écriture par ce gestionnaire (signalé une fois).

import type pg from 'pg'
import type { Queryable } from '../utils/db'
import { consoleUrl as getConsoleUrl } from '../forges/context'
import { enqueueScan, EnqueueScanError } from '../scans/enqueue'
import { checkFullName } from '../forges/types'
import { ensureTicket, writeError, type EnsureOutcome } from './ensure'
import { ticketComments } from './render'
import { ensureForgeTracker, getTracker, MISSING_PERMISSION, openTicketClient, projectTracker, trackerLocale, type TrackerRow } from './trackers'
import type { RemoteTicket, TicketClient } from './client'

type Db = Queryable & Pick<pg.Pool, 'connect'>

export const PASS_LIMITS = { create: 20, veille: 10, sync: 25, fixed: 50, verify: 20 }
/** Relecture d'un ticket ouvert au plus toutes les 10 minutes, d'un ticket fermé (réouverture) toutes les heures pendant 30 jours. */
/** Tickets dont le gestionnaire peut encore écrire (les autres attendent sans bloquer les files). */
const WRITABLE = `EXISTS (SELECT 1 FROM ticket_trackers k WHERE k.id = t.tracker_id AND k.enabled AND k.last_error IS DISTINCT FROM '${MISSING_PERMISSION}')`

export const OPEN_SYNC_MS = 10 * 60_000
export const CLOSED_SYNC_MS = 60 * 60_000

export interface PassReport {
  created: number
  linked: number
  synced: number
  closed: number
  reopened: number
  verifyScans: number
  fixedComments: number
  verifyComments: number
  errors: number
}

const emptyReport = (): PassReport => ({ created: 0, linked: 0, synced: 0, closed: 0, reopened: 0, verifyScans: 0, fixedComments: 0, verifyComments: 0, errors: 0 })

interface TicketRow {
  id: string
  tracker_id: string
  project_id: string
  external_id: string
  state: 'open' | 'closed'
  title: string
}

/** Clients ouverts pendant une passe (un par gestionnaire et cible). */
class Clients {
  private cache = new Map<string, TicketClient | null>()
  private trackers = new Map<string, TrackerRow | null>()
  private url: string | null | undefined
  constructor(private readonly db: Db) {}

  async tracker(id: string): Promise<TrackerRow | null> {
    if (!this.trackers.has(id)) this.trackers.set(id, await getTracker(this.db, id))
    return this.trackers.get(id)!
  }

  async consoleUrl(): Promise<string | null> {
    if (this.url === undefined) this.url = await getConsoleUrl()
    return this.url
  }

  /** Client du ticket : gestionnaire et cible du projet ; null si aucune écriture n'est possible. */
  async forTicket(t: Pick<TicketRow, 'tracker_id' | 'project_id'>): Promise<{ client: TicketClient, tracker: TrackerRow } | null> {
    const tracker = await this.tracker(t.tracker_id)
    if (!tracker || !tracker.enabled || tracker.last_error === MISSING_PERMISSION) return null
    const pt = await projectTracker(this.db, t.project_id)
    // Le projet a pu changer de gestionnaire : ses anciens tickets ne sont plus synchronisés.
    const target = pt?.tracker?.id === tracker.id ? pt.target : null
    if (!target) return null
    const key = `${tracker.id}|${target}`
    if (!this.cache.has(key)) {
      try {
        this.cache.set(key, await openTicketClient(this.db, tracker, target, await this.consoleUrl()))
      }
      catch (err) {
        await writeError(this.db, tracker, err)
        this.cache.set(key, null)
      }
    }
    const client = this.cache.get(key)
    return client ? { client, tracker } : null
  }

  /** Un droit manquant arrête les écritures de ce gestionnaire pour la suite de la passe. */
  forget(trackerId: string): void {
    this.trackers.set(trackerId, null)
  }
}

function count(report: PassReport, o: EnsureOutcome): void {
  if (o.status === 'created') report.created++
  else if (o.status === 'linked') report.linked++
  else if (o.status === 'error') report.errors++
}

/** Passe complète ; ne lève jamais (chaque étape est bornée et isolée). */
export async function ticketsPass(db: Db, opts: { now?: Date } = {}): Promise<PassReport> {
  const report = emptyReport()
  const clients = new Clients(db)
  // Gestionnaires des forges : créés d'office avant de regarder les confirmations.
  const forges = await db.query<{ id: string, kind: 'forgejo' | 'github' | 'gitlab', name: string }>('SELECT id::text, kind, name FROM forges')
  for (const f of forges.rows) {
    try {
      await ensureForgeTracker(db, f)
    }
    catch {
      report.errors++
    }
  }
  await createPass(db, report, opts.now)
  await veillePass(db, report, opts.now)
  await syncPass(db, clients, report)
  await verifyPass(db, clients, report)
  await fixedPass(db, clients, report)
  return report
}

/**
 * Créations automatiques. Seuls les projets dont le gestionnaire effectif est
 * actif et sans droit manquant sont retenus, les confirmations les plus
 * récentes d'abord : un projet bloqué n'affame jamais les autres.
 */
async function createPass(db: Db, report: PassReport, now?: Date): Promise<void> {
  const r = await db.query<{ id: string }>(
    `SELECT f.id::text FROM findings f
       JOIN projects p ON p.id = f.project_id
       JOIN users u ON u.id = f.status_by
       JOIN LATERAL (
         SELECT k.enabled, k.last_error, k.created_at FROM ticket_trackers k
          WHERE (p.ticket_tracker_id IS NOT NULL AND k.id = p.ticket_tracker_id)
             OR (p.ticket_tracker_id IS NULL AND k.kind <> 'jira' AND k.forge_id = p.forge_id)
          ORDER BY k.created_at LIMIT 1) k ON k.enabled AND k.last_error IS DISTINCT FROM '${MISSING_PERMISSION}'
      WHERE f.status = 'confirmed' AND u.kind = 'human' AND p.archived_at IS NULL AND p.ticket_min_severity <> 'off'
        AND f.status_at > now() - interval '30 days' AND f.status_at >= k.created_at
        AND (CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)
            >= (CASE p.ticket_min_severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)
        AND NOT EXISTS (SELECT 1 FROM ticket_findings tf WHERE tf.finding_id = f.id)
      ORDER BY f.status_at DESC, f.id
      LIMIT $1`, [PASS_LIMITS.create])
  for (const { id } of r.rows) {
    try {
      count(report, await ensureTicket(db, id, { now }))
    }
    catch {
      report.errors++
    }
  }
}

/**
 * 1.3.2 (W13) : tickets des alertes de veille des 30 derniers jours, sans
 * attendre le tri. Mêmes conditions de gestionnaire et de seuil que les
 * confirmations ; au plus PASS_LIMITS.veille par passe.
 */
async function veillePass(db: Db, report: PassReport, now?: Date): Promise<void> {
  const r = await db.query<{ id: string }>(
    `SELECT f.id::text FROM veille_alerts va
       JOIN findings f ON f.id = va.finding_id
       JOIN projects p ON p.id = f.project_id
       JOIN LATERAL (
         SELECT k.enabled, k.last_error, k.created_at FROM ticket_trackers k
          WHERE (p.ticket_tracker_id IS NOT NULL AND k.id = p.ticket_tracker_id)
             OR (p.ticket_tracker_id IS NULL AND k.kind <> 'jira' AND k.forge_id = p.forge_id)
          ORDER BY k.created_at LIMIT 1) k ON k.enabled AND k.last_error IS DISTINCT FROM '${MISSING_PERMISSION}'
      WHERE NOT va.baseline AND va.alerted_at > now() - interval '30 days' AND va.alerted_at >= k.created_at
        AND f.status IN ('new', 'confirmed') AND p.archived_at IS NULL AND p.ticket_min_severity <> 'off'
        AND (CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)
            >= (CASE p.ticket_min_severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)
        AND NOT EXISTS (SELECT 1 FROM ticket_findings tf WHERE tf.finding_id = f.id)
        AND (va.ticket_tried_at IS NULL OR va.ticket_tried_at < now() - interval '1 hour')
      ORDER BY va.ticket_tried_at NULLS FIRST, va.alerted_at DESC, f.id
      LIMIT $1`, [PASS_LIMITS.veille])
  for (const { id } of r.rows) {
    try {
      await db.query(`UPDATE veille_alerts SET ticket_tried_at = now() WHERE finding_id = $1`, [id])
      count(report, await ensureTicket(db, id, { now, veille: true }))
    }
    catch {
      report.errors++
    }
  }
}

/** Relit l'état d'un ticket et en tire les conséquences (fermeture, réouverture). */
export async function syncTicket(db: Db, t: TicketRow, client: TicketClient, report: PassReport = emptyReport()): Promise<void> {
  const remote: RemoteTicket | null = await client.get(t.external_id)
  report.synced++
  // Introuvable (404) : supprimé, ou accès au dépôt retiré. Jamais pris pour une
  // fermeture : l'état reste inchangé et aucune analyse n'est lancée.
  if (!remote) {
    await db.query('UPDATE tickets SET last_synced_at = now() WHERE id = $1', [t.id])
    return
  }
  const state = remote.state
  if (state === 'closed' && t.state === 'open') {
    const verify = await verifyScan(db, t.project_id)
    await db.query(
      `UPDATE tickets SET state = 'closed', closed_at = now(), verify_scan_id = $2, verify_notified_at = NULL, last_synced_at = now(),
              title = COALESCE($3, title) WHERE id = $1`, [t.id, verify, remote.title])
    report.closed++
    if (verify) report.verifyScans++
  }
  else if (state === 'open' && t.state === 'closed') {
    await db.query(
      `UPDATE tickets SET state = 'open', closed_at = NULL, verify_scan_id = NULL, verify_notified_at = NULL, last_synced_at = now(),
              title = COALESCE($2, title) WHERE id = $1`, [t.id, remote.title])
    report.reopened++
  }
  else {
    await db.query('UPDATE tickets SET last_synced_at = now(), title = COALESCE($2, title) WHERE id = $1', [t.id, remote.title])
  }
}

/** Analyse de vérification à la fermeture : branche principale, déclencheur planifié (priorité normale de G17). */
async function verifyScan(db: Db, projectId: string): Promise<string | null> {
  const p = await db.query<{ source_kind: string, default_branch: string | null }>(
    'SELECT source_kind, default_branch FROM projects WHERE id = $1 AND archived_at IS NULL', [projectId])
  const row = p.rows[0]
  if (row?.source_kind !== 'git') return null
  try {
    return (await enqueueScan(db, { projectId, ref: row.default_branch || 'main', trigger: 'schedule' })).scanId
  }
  catch (err) {
    if (err instanceof EnqueueScanError) return null
    throw err
  }
}

async function syncPass(db: Db, clients: Clients, report: PassReport): Promise<void> {
  const r = await db.query<TicketRow>(
    `SELECT id::text, tracker_id::text, project_id::text, external_id, state, title FROM tickets t
      WHERE ${WRITABLE} AND ((state = 'open' AND (last_synced_at IS NULL OR last_synced_at < now() - $1::interval))
         OR (state = 'closed' AND closed_at > now() - interval '30 days' AND (last_synced_at IS NULL OR last_synced_at < now() - $2::interval)))
      ORDER BY last_synced_at NULLS FIRST, id
      LIMIT $3`, [`${OPEN_SYNC_MS / 1000} seconds`, `${CLOSED_SYNC_MS / 1000} seconds`, PASS_LIMITS.sync])
  for (const t of r.rows) {
    // Plus d'écriture possible pour ce ticket (projet passé à un autre gestionnaire) : relu plus tard, sans bloquer la file.
    if (await withClient(db, clients, t, report, c => syncTicket(db, t, c, report)) === 'no-client') {
      await db.query('UPDATE tickets SET last_synced_at = now() WHERE id = $1', [t.id])
    }
  }
}

/** « no-client » : aucune écriture possible (gestionnaire désactivé, droit manquant, projet passé à un autre gestionnaire). */
type ClientRun = 'ok' | 'no-client' | 'error'

async function withClient(db: Db, clients: Clients, t: Pick<TicketRow, 'tracker_id' | 'project_id'>, report: PassReport, fn: (c: TicketClient) => Promise<void>): Promise<ClientRun> {
  const got = await clients.forTicket(t)
  if (!got) return 'no-client'
  try {
    await fn(got.client)
    return 'ok'
  }
  catch (err) {
    report.errors++
    const out = await writeError(db, got.tracker, err)
    if (out.status === 'skipped') clients.forget(got.tracker.id)
    return 'error'
  }
}

/** Issue de l'analyse de vérification : « toujours présent » dit sur le ticket, une fois. */
async function verifyPass(db: Db, clients: Clients, report: PassReport): Promise<void> {
  const r = await db.query<TicketRow & { scan_status: string, scan_number: number, scan_id: string }>(
    `SELECT t.id::text, t.tracker_id::text, t.project_id::text, t.external_id, t.state, t.title,
            s.status AS scan_status, s.number AS scan_number, s.id::text AS scan_id
       FROM tickets t JOIN scans s ON s.id = t.verify_scan_id
      WHERE t.state = 'closed' AND t.verify_notified_at IS NULL AND s.status IN ('done', 'error', 'cancelled') AND ${WRITABLE}
      ORDER BY t.closed_at, t.id LIMIT $1`, [PASS_LIMITS.verify])
  for (const t of r.rows) {
    const tracker = await clients.tracker(t.tracker_id)
    const locale = tracker ? trackerLocale(tracker) : 'fr'
    let body: string | null = null
    if (t.scan_status !== 'done') body = ticketComments.verifyFailed(locale, t.scan_number)
    else {
      const still = await db.query<{ id: string }>(
        `SELECT f.id::text FROM ticket_findings tf JOIN findings f ON f.id = tf.finding_id
          WHERE tf.ticket_id = $1 AND f.status NOT IN ('fixed', 'false-positive', 'accepted')
            AND EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.scan_id = $2 AND sf.finding_id = f.id)
          ORDER BY f.id`, [t.id, t.scan_id])
      if (still.rows.length) body = ticketComments.stillPresent(locale, t.scan_number, still.rows.map(x => x.id))
    }
    if (body) {
      const text = body
      const run = await withClient(db, clients, t, report, c => c.comment(t.external_id, text))
      if (run === 'error') continue
      if (run === 'ok') report.verifyComments++
    }
    await db.query('UPDATE tickets SET verify_notified_at = now() WHERE id = $1', [t.id])
  }
}

/** Résultat corrigé par une analyse : commentaire une seule fois ; jamais de fermeture. */
async function fixedPass(db: Db, clients: Clients, report: PassReport): Promise<void> {
  // Un résultat réapparu (statut « nouveau ») sera de nouveau signalé s'il est corrigé.
  await db.query(
    `UPDATE ticket_findings tf SET fixed_notified_at = NULL FROM findings f
      WHERE f.id = tf.finding_id AND tf.fixed_notified_at IS NOT NULL AND f.status <> 'fixed'`)
  const r = await db.query<TicketRow & { finding_id: string, scan_number: number | null }>(
    `SELECT t.id::text, t.tracker_id::text, t.project_id::text, t.external_id, t.state, t.title, f.id::text AS finding_id,
            (SELECT s.number FROM scans s WHERE s.project_id = f.project_id AND s.status = 'done' AND s.trigger <> 'local'
              ORDER BY s.finished_at DESC NULLS LAST, s.number DESC LIMIT 1) AS scan_number
       FROM ticket_findings tf JOIN tickets t ON t.id = tf.ticket_id JOIN findings f ON f.id = tf.finding_id
      WHERE f.status = 'fixed' AND tf.fixed_notified_at IS NULL AND ${WRITABLE}
      ORDER BY f.status_at, f.id LIMIT $1`, [PASS_LIMITS.fixed])
  for (const t of r.rows) {
    // Ticket déjà fermé : l'analyse de vérification en rend compte, rien à ajouter.
    if (t.state === 'open') {
      const tracker = await clients.tracker(t.tracker_id)
      const text = ticketComments.fixed(tracker ? trackerLocale(tracker) : 'fr', t.finding_id, t.scan_number ?? 0)
      const run = await withClient(db, clients, t, report, c => c.comment(t.external_id, text))
      if (run === 'error') continue
      if (run === 'ok') report.fixedComments++
    }
    await db.query('UPDATE ticket_findings SET fixed_notified_at = now() WHERE ticket_id = $1 AND finding_id = $2', [t.id, t.finding_id])
  }
}

/**
 * Webhook « issues » d'une forge (J1) : le ticket est relu tout de suite dans
 * la forge (le contenu du webhook n'est jamais cru sur parole).
 */
export async function handleIssueEvent(db: Db, forgeId: string, repo: string, payload: Record<string, unknown>): Promise<string> {
  const issue = (payload.issue ?? payload.object_attributes) as { number?: unknown, iid?: unknown } | undefined
  const n = issue?.number ?? issue?.iid
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1) return 'issue-ignored'
  try {
    checkFullName(repo)
  }
  catch {
    return 'issue-ignored'
  }
  const r = await db.query<TicketRow & { repo: string | null, key: string | null }>(
    `SELECT t.id::text, t.tracker_id::text, t.project_id::text, t.external_id, t.state, t.title, p.repo_full_name AS repo, p.ticket_project_key AS key
       FROM tickets t JOIN ticket_trackers k ON k.id = t.tracker_id JOIN projects p ON p.id = t.project_id
      WHERE k.forge_id = $1 AND k.kind <> 'jira' AND t.external_id = $2`, [forgeId, String(n)])
  const t = r.rows.find(x => (x.key ?? x.repo)?.toLowerCase() === repo.toLowerCase())
  if (!t) return 'unknown-ticket'
  const clients = new Clients(db)
  return (await withClient(db, clients, t, emptyReport(), c => syncTicket(db, t, c))) === 'ok' ? 'ok' : 'ticket-not-synced'
}

/** État d'un ticket affiché sur le résultat. */
export interface FindingTicket {
  id: string
  external_id: string
  external_url: string
  state: 'open' | 'closed'
  title: string
  ai_drafted: boolean
  linked_by: string
  last_synced_at: string | null
  closed_at: string | null
  verify_scan: { id: string, number: number, status: string } | null
  tracker: { id: string, kind: string, name: string }
}

const TS = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export async function findingTicket(db: Queryable, findingId: string): Promise<FindingTicket | null> {
  const r = await db.query<FindingTicket & { v_id: string | null, v_number: number | null, v_status: string | null, k_kind: string, k_name: string }>(
    `SELECT t.id::text, t.external_id, t.external_url, t.state, t.title, t.ai_drafted, tf.linked_by,
            ${TS('t.last_synced_at')} AS last_synced_at, ${TS('t.closed_at')} AS closed_at,
            s.id::text AS v_id, s.number AS v_number, s.status AS v_status,
            k.id::text AS k_id, k.kind AS k_kind, k.name AS k_name
       FROM ticket_findings tf JOIN tickets t ON t.id = tf.ticket_id JOIN ticket_trackers k ON k.id = t.tracker_id
       LEFT JOIN scans s ON s.id = t.verify_scan_id
      WHERE tf.finding_id = $1`, [findingId])
  const x = r.rows[0] as (typeof r.rows)[number] & { k_id: string } | undefined
  if (!x) return null
  return {
    id: x.id, external_id: x.external_id, external_url: x.external_url, state: x.state, title: x.title, ai_drafted: x.ai_drafted,
    linked_by: x.linked_by, last_synced_at: x.last_synced_at, closed_at: x.closed_at,
    verify_scan: x.v_id ? { id: x.v_id, number: x.v_number!, status: x.v_status! } : null,
    tracker: { id: x.k_id, kind: x.k_kind, name: x.k_name },
  }
}
