// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 44 (0.9, chantier B) : ensureTicket(db, findingId) crée le ticket
// d'un résultat confirmé, ou l'y rattache, jamais en double :
// - un verrou consultatif par résultat sérialise les passes et les clics ;
// - la contrainte ticket_findings_one_ticket garde un seul ticket par résultat ;
// - aucun ticket du gestionnaire n'est adopté sur la foi de son contenu (un
//   repère se recopie) : seule une création interrompue entre l'écriture
//   distante et l'enregistrement peut laisser un doublon.
// I26 : avant de créer, un ticket ouvert semblable du MÊME projet est
// cherché : recoupement exact (F16), même règle sur le même fichier ou le
// même composant, puis résultats semblables par embeddings (I7) quand un
// modèle d'embedding existe. Au-dessus du seuil, le résultat est rattaché
// (linked_by = 'similar') avec un commentaire. Rédaction par l'IA (tâche
// draft-ticket) sauf sans connecteur ou pour un projet « aucun envoi à
// l'IA » : gabarit standard.
// Un résultat faux positif ou accepté n'a jamais de ticket ; un ticket n'est
// jamais fermé par l'appliance.
// 1.3.2 (W13) : un résultat ouvert visé par une alerte de veille (exploitation
// avérée, exploit outillé, paquet malveillant) a son ticket sans attendre le
// tri d'une personne ; le seuil de gravité du projet reste appliqué.

import type pg from 'pg'
import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { ForgeError } from '../forges/http'
import { consoleUrl as getConsoleUrl } from '../forges/context'
import { connectorEnabled, enqueueAiTask } from '../ai/enqueue'
import { DraftTicketOutput } from '../ai/tasks/ticket'
import { EFFECTIVE_STATUS } from '../findings/triage'
import type { TicketClient } from './client'
import { renderTicket, ticketComments, type AiDraft, type TicketFinding, type TicketLocale } from './render'
import {
  clearTrackerError, markMissingPermission, noteTrackerError, openTicketClient, projectTracker, trackerLocale,
  type MinSeverity, type ProjectTracker, type TrackerRow,
} from './trackers'

type Db = Queryable & Pick<pg.Pool, 'connect'>

/** Attente au plus de la rédaction IA avant de créer avec le gabarit standard. */
export const AI_DRAFT_WAIT_MS = 10 * 60_000

export type SkipReason = 'not-found' | 'not-confirmed' | 'below-threshold' | 'not-human' | 'before-tracker' | 'busy' | 'waiting-ai'
  | 'no-tracker' | 'disabled' | 'missing-permission' | 'no-access' | 'no-key' | 'archived' | 'ticket-closed'

export type EnsureOutcome
  = | { status: 'exists', ticketId: string }
    | { status: 'created', ticketId: string, aiDrafted: boolean }
    | { status: 'linked', ticketId: string, linkedBy: 'similar' | 'manual' }
    | { status: 'skipped', reason: SkipReason }
    | { status: 'error', code: string }

export interface EnsureOptions {
  /** Demande d'une personne (bouton de la console) : sans seuil de gravité, sans attente de l'IA. */
  manual?: boolean
  /** Rattachement manuel à ce ticket (même projet, ouvert). */
  attachTo?: string | null
  /** W13 : création demandée par une alerte de veille (résultat nouveau ou confirmé). */
  veille?: boolean
  actor?: AuditActor
  now?: Date
}

const FINDING_SQL = `SELECT f.id::text, f.project_id::text, f.fingerprint, f.tool, f.rule_id, f.category, f.severity, f.title, f.message,
         f.path, f.start_line, f.cwe, f.vuln_ids, f.package, f.secret_type, f.malicious, f.owners, f.correlation_key,
         (${EFFECTIVE_STATUS}) AS status, f.status_at, u.kind AS status_by_kind
    FROM findings f LEFT JOIN users u ON u.id = f.status_by WHERE f.id = $1`

interface FindingRowT extends TicketFinding {
  correlation_key: string | null
  status: string
  status_at: Date | null
  status_by_kind: string | null
}

const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }

export function meetsThreshold(severity: string, min: MinSeverity): boolean {
  if (min === 'off') return false
  return (SEV_RANK[severity] ?? 0) >= (SEV_RANK[min] ?? 99)
}

const lockKey = (findingId: string) => `scanoria:ticket:${findingId}`

/** W13 : instant de l'alerte de veille du résultat (jamais une reprise sans alerte). */
async function veilleAlertAt(db: Queryable, findingId: string): Promise<Date | null> {
  const r = await db.query<{ alerted_at: Date }>(`SELECT alerted_at FROM veille_alerts WHERE finding_id = $1 AND NOT baseline`, [findingId])
  return r.rows[0]?.alerted_at ?? null
}

/** Contrat 44 : crée ou rattache le ticket d'un résultat confirmé ; jamais deux tickets. */
export async function ensureTicket(db: Db, findingId: string, opts: EnsureOptions = {}): Promise<EnsureOutcome> {
  const client = await db.connect()
  let locked = false
  try {
    locked = (await client.query<{ ok: boolean }>('SELECT pg_try_advisory_lock(hashtext($1)) AS ok', [lockKey(findingId)])).rows[0]?.ok === true
    if (!locked) return { status: 'skipped', reason: 'busy' }
    return await ensureLocked(client, findingId, opts)
  }
  finally {
    let unlocked = !locked
    if (locked) unlocked = await client.query('SELECT pg_advisory_unlock(hashtext($1))', [lockKey(findingId)]).then(() => true, () => false)
    // Verrou non levé : la connexion est détruite plutôt que rendue au pool avec lui.
    client.release(!unlocked)
  }
}

async function ensureLocked(db: pg.PoolClient, findingId: string, opts: EnsureOptions): Promise<EnsureOutcome> {
  const linked = await db.query<{ ticket_id: string }>('SELECT ticket_id::text FROM ticket_findings WHERE finding_id = $1', [findingId])
  if (linked.rows[0]) return { status: 'exists', ticketId: linked.rows[0].ticket_id }
  const f = (await db.query<FindingRowT>(FINDING_SQL, [findingId])).rows[0]
  if (!f) return { status: 'skipped', reason: 'not-found' }
  // H9 : seul un résultat confirmé (statut de tri d'une personne) a un ticket ;
  // W13 : un résultat ouvert visé par une alerte de veille aussi.
  const alertAt = opts.veille ? await veilleAlertAt(db, findingId) : null
  if (opts.veille ? alertAt === null || (f.status !== 'new' && f.status !== 'confirmed') : f.status !== 'confirmed') {
    return { status: 'skipped', reason: 'not-confirmed' }
  }
  const pt = await projectTracker(db, f.project_id)
  if (!pt?.tracker) return { status: 'skipped', reason: 'no-tracker' }
  if (pt.status !== 'ok') return { status: 'skipped', reason: pt.status as SkipReason }
  const tracker = pt.tracker
  if (!opts.manual) {
    if (!opts.veille && f.status_by_kind !== 'human') return { status: 'skipped', reason: 'not-human' }
    if (!meetsThreshold(f.severity, pt.minSeverity)) return { status: 'skipped', reason: 'below-threshold' }
    // Création automatique pour les confirmations (ou alertes) faites depuis la mise en service du gestionnaire.
    const since = opts.veille ? alertAt : f.status_at
    if (!since || since.getTime() < Date.parse(tracker.created_at)) return { status: 'skipped', reason: 'before-tracker' }
  }
  const url = await getConsoleUrl()
  let tc: TicketClient
  try {
    tc = await openTicketClient(db, tracker, pt.target!, url)
  }
  catch (err) {
    return writeError(db, tracker, err)
  }
  const locale = trackerLocale(tracker)

  // Rattachement : choisi par une personne, ou ticket ouvert semblable (I26).
  const candidate = opts.attachTo
    ? { ticketId: opts.attachTo, linkedBy: 'manual' as const }
    : await similarTicket(db, f, tracker.id)
  if (candidate) {
    const t = await db.query<{ external_id: string, state: string }>(
      'SELECT external_id, state FROM tickets WHERE id = $1 AND project_id = $2 AND tracker_id = $3', [candidate.ticketId, f.project_id, tracker.id])
    const row = t.rows[0]
    if (!row && opts.attachTo) return { status: 'skipped', reason: 'not-found' }
    if (row) {
      let remote
      try {
        remote = await tc.get(row.external_id)
      }
      catch (err) {
        return writeError(db, tracker, err)
      }
      // Ticket introuvable (404 : supprimé, ou accès retiré) : jamais tenu pour fermé, simplement pas rattaché.
      if (!remote) {
        if (opts.attachTo) return { status: 'skipped', reason: 'not-found' }
      }
      else if (remote.state === 'closed') {
        await db.query(`UPDATE tickets SET state = 'closed', closed_at = COALESCE(closed_at, now()), last_synced_at = now() WHERE id = $1`, [candidate.ticketId])
        if (opts.attachTo) return { status: 'skipped', reason: 'ticket-closed' }
      }
      else {
        await db.query(`INSERT INTO ticket_findings (ticket_id, finding_id, linked_by) VALUES ($1, $2, $3)`, [candidate.ticketId, f.id, candidate.linkedBy])
        try {
          await tc.comment(row.external_id, ticketComments.similar(locale, f, url))
        }
        catch (err) {
          await writeError(db, tracker, err)
        }
        await audit(db, opts.actor, 'tickets.link', candidate.ticketId, { finding_id: f.id, linked_by: candidate.linkedBy })
        return { status: 'linked', ticketId: candidate.ticketId, linkedBy: candidate.linkedBy }
      }
    }
  }

  // Aucune adoption d'un ticket du gestionnaire qui porterait le repère du
  // résultat : le repère se calcule depuis l'empreinte, n'importe quel
  // contributeur pourrait en écrire un et détourner le résultat.

  const draft = await aiDraft(db, f, pt, locale, opts)
  if (draft === 'wait') return { status: 'skipped', reason: 'waiting-ai' }
  const content = renderTicket(f, { locale, consoleUrl: url, ai: draft })
  let remote
  try {
    remote = await tc.create({ title: content.title, body: content.body, assignees: f.owners ?? [] })
  }
  catch (err) {
    return writeError(db, tracker, err)
  }
  const id = await recordTicket(db, tracker.id, f, remote, content.aiDrafted)
  await clearTransientError(db, tracker)
  await audit(db, opts.actor, 'tickets.create', id, { finding_id: f.id, tracker_id: tracker.id, external_id: remote.externalId, ai_drafted: content.aiDrafted })
  return { status: 'created', ticketId: id, aiDrafted: content.aiDrafted }
}

async function recordTicket(db: pg.PoolClient, trackerId: string, f: TicketFinding, remote: { externalId: string, url: string, state: 'open' | 'closed', title: string }, aiDrafted: boolean): Promise<string> {
  await db.query('BEGIN')
  try {
    const r = await db.query<{ id: string }>(
      `INSERT INTO tickets (tracker_id, project_id, external_id, external_url, state, title, ai_drafted, last_synced_at, closed_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, now(), CASE WHEN $5 = 'closed' THEN now() END)
       ON CONFLICT (tracker_id, external_id) DO UPDATE SET last_synced_at = now()
       RETURNING id::text`,
      [trackerId, f.project_id, remote.externalId, remote.url, remote.state, remote.title.slice(0, 300), aiDrafted])
    const id = r.rows[0]!.id
    await db.query(`INSERT INTO ticket_findings (ticket_id, finding_id, linked_by) VALUES ($1, $2, 'created')`, [id, f.id])
    await db.query('COMMIT')
    return id
  }
  catch (err) {
    await db.query('ROLLBACK').catch(() => {})
    throw err
  }
}

/**
 * Rédaction I26 : la sortie de draft-ticket si elle est faite (modèle et
 * empreinte) ; « wait » tant qu'elle est attendue (création automatique,
 * 10 minutes au plus) ; null : gabarit standard (sans connecteur, projet
 * « aucun envoi à l'IA », tâche en échec ou désactivée par son banc d'essai).
 */
async function aiDraft(db: Queryable, f: TicketFinding, pt: ProjectTracker, locale: TicketLocale, opts: EnsureOptions): Promise<AiDraft | 'wait' | null> {
  if (pt.aiOptOut || !(await connectorEnabled())) return null
  const r = await db.query<{ status: string, output: unknown, model: string | null, model_digest: string | null, created_at: Date }>(
    `SELECT status, output, model, model_digest, created_at FROM ai_tasks
      WHERE kind = 'draft-ticket' AND subject_type = 'ticket' AND subject_id = $1 AND project_id = $2 AND locale = $3
      ORDER BY created_at DESC LIMIT 1`, [f.id, f.project_id, locale])
  const task = r.rows[0]
  if (task?.status === 'done') {
    const parsed = DraftTicketOutput.safeParse(task.output)
    if (parsed.success && task.model && task.model_digest) return { ...parsed.data, model: task.model, digest: task.model_digest }
    return null
  }
  if (opts.manual) return null
  const now = (opts.now ?? new Date()).getTime()
  if (task && (task.status === 'queued' || task.status === 'running')) return now - task.created_at.getTime() < AI_DRAFT_WAIT_MS ? 'wait' : null
  if (task) return null
  const id = await enqueueAiTask(db, { kind: 'draft-ticket', subjectType: 'ticket', subjectId: f.id, projectId: f.project_id, locale })
  return id ? 'wait' : null
}

/**
 * I26 : ticket ouvert semblable du même projet et du même gestionnaire.
 * Recoupement exact ou même règle sur le même fichier, le même composant ou
 * le même dossier ; puis voisins I7 (embeddings, seuil du banc d'essai).
 */
export async function similarTicket(db: Queryable, f: TicketFinding & { correlation_key: string | null }, trackerId: string): Promise<{ ticketId: string, linkedBy: 'similar' } | null> {
  const dir = f.path && f.path.includes('/') ? f.path.slice(0, f.path.lastIndexOf('/') + 1) : null
  const lexical = await db.query<{ ticket_id: string }>(
    `SELECT tf.ticket_id::text,
            CASE WHEN $3::text IS NOT NULL AND o.correlation_key = $3 THEN 4
                 WHEN o.tool = $4 AND o.rule_id = $5 AND o.path IS NOT DISTINCT FROM $6 AND $6::text IS NOT NULL THEN 3
                 WHEN o.tool = $4 AND o.rule_id = $5 AND $7::text IS NOT NULL AND o.package->>'name' = $7 THEN 3
                 WHEN o.tool = $4 AND o.rule_id = $5 AND $8::text IS NOT NULL AND left(o.path, length($8)) = $8 AND position('/' IN substr(o.path, length($8) + 1)) = 0 THEN 2
                 ELSE 0 END AS score
       FROM ticket_findings tf
       JOIN tickets t ON t.id = tf.ticket_id
       JOIN findings o ON o.id = tf.finding_id
      WHERE t.project_id = $1 AND t.tracker_id = $2 AND t.state = 'open' AND o.id <> $9
      ORDER BY score DESC, t.created_at DESC, tf.ticket_id
      LIMIT 1`,
    [f.project_id, trackerId, f.correlation_key, f.tool, f.rule_id, f.path, f.package?.name ?? null, dir, f.id])
  const best = lexical.rows[0] as { ticket_id: string, score: number } | undefined
  if (best && best.score > 0) return { ticketId: best.ticket_id, linkedBy: 'similar' }
  // I7 : voisins calculés par scanoria-ai pour ce résultat (même projet, au-dessus du seuil du banc d'essai).
  const emb = await db.query<{ output: { similar?: { id?: unknown, score?: unknown }[] } | null }>(
    `SELECT output FROM ai_tasks WHERE kind = 'embed-finding' AND subject_type = 'finding' AND subject_id = $1 AND project_id = $2 AND status = 'done'
      ORDER BY finished_at DESC NULLS LAST LIMIT 1`, [f.id, f.project_id])
  const neighbours = (emb.rows[0]?.output?.similar ?? [])
    .filter((n): n is { id: string, score: number } => typeof n?.id === 'string' && typeof n.score === 'number')
  if (!neighbours.length) return null
  const r = await db.query<{ ticket_id: string, finding_id: string }>(
    `SELECT tf.ticket_id::text, tf.finding_id::text FROM ticket_findings tf JOIN tickets t ON t.id = tf.ticket_id
      WHERE tf.finding_id = ANY($1::uuid[]) AND t.project_id = $2 AND t.tracker_id = $3 AND t.state = 'open'`,
    [neighbours.map(n => n.id), f.project_id, trackerId])
  const byFinding = new Map(r.rows.map(x => [x.finding_id, x.ticket_id]))
  const hit = neighbours.find(n => byFinding.has(n.id))
  return hit ? { ticketId: byFinding.get(hit.id)!, linkedBy: 'similar' } : null
}

async function audit(db: Queryable, actor: AuditActor | undefined, action: string, ticketId: string, details: Record<string, unknown>): Promise<void> {
  await writeAudit(db, { actor: actor ?? { type: 'system' }, action, outcome: 'success', targetType: 'ticket', targetId: ticketId, details })
}

async function clearTransientError(db: Queryable, tracker: TrackerRow): Promise<void> {
  if (tracker.last_error) await clearTrackerError(db, tracker.id)
}

/** Erreur d'écriture : droit manquant (signalé une fois, plus d'écriture), sinon notée. */
export async function writeError(db: Queryable, tracker: Pick<TrackerRow, 'id'>, err: unknown): Promise<EnsureOutcome> {
  const code = err instanceof ForgeError ? err.code : 'E_TICKET_INTERNAL'
  if (code === 'E_FORGE_AUTH') {
    await markMissingPermission(db, tracker.id, `${code}${err instanceof ForgeError && err.status ? ` ${err.status}` : ''}`)
    return { status: 'skipped', reason: 'missing-permission' }
  }
  await noteTrackerError(db, tracker.id, code)
  return { status: 'error', code }
}
