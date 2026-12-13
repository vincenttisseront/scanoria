// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : processus de fond des notifications (contrat 43). Il prend les envois
// échus (SKIP LOCKED : jamais deux fois le même), les regroupe par rafale,
// relit le destinataire (actif, rôle, langue, courriel), rend le message et
// l'envoie. Échec : relance avec recul exponentiel ; au 20e essai, l'envoi est
// abandonné (« dead »). Envoyé ou abandonné, son contenu est effacé : seule
// son empreinte reste. Livraison « au moins une fois » : si la base tombe
// juste après un envoi réussi, l'envoi est repris à la fin du bail (le
// récepteur dédoublonne par X-Scanoria-Delivery). Aucune requête de la console n'attend ce processus.

import type { Queryable } from '../utils/db'
import { decryptSecret } from '../utils/secrets'
import { consoleUrl as defaultConsoleUrl } from '../forges/context'
import { connectorEnabled } from '../ai/enqueue'
import { AI_NOTE_SUBJECT, AI_NOTE_TASK, BURST_EVENTS, noteSubjectId, CROSS_PROJECT_BURST, NOTIFY_EVENTS, renderEmail, roleAllows, webhookPayload, type AiNote, type AiNoteTask, type NotifyData, type NotifyEvent, type RenderContext, type RenderedEmail } from './render'
import { weeklyCsv, weeklyFileName } from '../reports/weekly'
import { canonicalJson, webhookHeaders } from './signature'
import { SmtpConfig, WebhookConfig } from './config'
import { postWebhook, safeError, sendEmail } from './transport'
import { appliancePolicy, defaultNativeTransports, isNativeKind, sendNative, type ChannelKind, type NativeTransports } from './native'
import type { OutboundPolicy } from './outbound'

export const MAX_ATTEMPTS = 20
/** Attente maximale du résumé IA (I5) avant d'envoyer sans lui. */
export const AI_WAIT_MS = 5 * 60_000
const CLAIM_LEASE = '5 minutes'
/** Envois d'un canal désactivé gardés en attente au plus 7 jours. */
export const DISABLED_KEEP_MS = 7 * 86_400_000

/** Recul : 30 s, 1 min, 2 min… plafonné à 6 h, avec ±10 % d'aléa. */
export function backoffMs(attempts: number, random = Math.random): number {
  const base = Math.min(6 * 3600_000, 30_000 * 2 ** Math.max(0, attempts - 1))
  return Math.round(base * (0.9 + 0.2 * random()))
}

export interface SenderDeps {
  sendEmail: typeof sendEmail
  postWebhook: typeof postWebhook
  consoleUrl: () => Promise<string | null>
  aiEnabled: () => Promise<boolean>
  now: () => number
  /** 1.0 (J10) : transports des canaux natifs et syslog, politique d'adresses (défauts si absents). */
  native?: NativeTransports
  policy?: () => Promise<OutboundPolicy>
}

export const defaultDeps: SenderDeps = {
  sendEmail,
  postWebhook,
  consoleUrl: defaultConsoleUrl,
  aiEnabled: () => connectorEnabled(),
  now: () => Date.now(),
}

interface DueRow {
  id: string
  channel_id: string
  event: NotifyEvent
  project_id: string | null
  user_id: string | null
  data: NotifyData | null
  attempts: number
  created_at: Date
}

interface ChannelRow { id: string, kind: ChannelKind, config: unknown, credential_id: string | null, enabled: boolean }
interface UserRow { id: string, role: string, is_active: boolean, email: string | null, locale: 'fr' | 'en' }

export interface PassResult { sent: number, failed: number, dead: number, postponed: number }

async function claim(db: Queryable, limit: number): Promise<DueRow[]> {
  const { rows } = await db.query<DueRow>(
    `UPDATE notification_deliveries d SET next_attempt_at = now() + interval '${CLAIM_LEASE}'
      WHERE d.id IN (SELECT id FROM notification_deliveries
                      WHERE status IN ('pending', 'failed') AND next_attempt_at <= now()
                      ORDER BY next_attempt_at, created_at LIMIT $1 FOR UPDATE SKIP LOCKED)
      RETURNING d.id::text, d.channel_id::text, d.event, d.project_id::text, d.user_id::text, d.data, d.attempts, d.created_at`,
    [limit])
  return rows.filter(r => (NOTIFY_EVENTS as readonly string[]).includes(r.event))
}

async function finish(db: Queryable, ids: string[], ok: boolean, error: string | null, deps: SenderDeps): Promise<'sent' | 'failed' | 'dead'> {
  if (ok) {
    await db.query(
      `UPDATE notification_deliveries SET status = 'sent', sent_at = now(), attempts = LEAST(attempts + 1, $2), data = NULL, error = NULL
        WHERE id = ANY($1::uuid[])`, [ids, MAX_ATTEMPTS])
    return 'sent'
  }
  const r = await db.query<{ attempts: number }>(
    `UPDATE notification_deliveries SET attempts = LEAST(attempts + 1, $2), error = $3,
            status = CASE WHEN attempts + 1 >= $2 THEN 'dead' ELSE 'failed' END,
            data = CASE WHEN attempts + 1 >= $2 THEN NULL ELSE data END
      WHERE id = ANY($1::uuid[]) RETURNING attempts`, [ids, MAX_ATTEMPTS, (error ?? 'error').slice(0, 1000)])
  const attempts = Math.max(0, ...r.rows.map(x => x.attempts))
  if (attempts >= MAX_ATTEMPTS) return 'dead'
  await db.query(`UPDATE notification_deliveries SET next_attempt_at = to_timestamp($2 / 1000.0) WHERE id = ANY($1::uuid[]) AND status = 'failed'`,
    [ids, deps.now() + backoffMs(attempts)])
  return 'failed'
}

/** Abandon immédiat (canal désactivé ou supprimé, destinataire plus autorisé) : rien n'est envoyé. */
async function drop(db: Queryable, ids: string[], error: string): Promise<void> {
  await db.query(
    `UPDATE notification_deliveries SET status = 'dead', data = NULL, error = $2 WHERE id = ANY($1::uuid[])`, [ids, error])
}

async function postpone(db: Queryable, ids: string[], ms: number, deps: SenderDeps): Promise<void> {
  await db.query(`UPDATE notification_deliveries SET next_attempt_at = to_timestamp($2 / 1000.0) WHERE id = ANY($1::uuid[])`, [ids, deps.now() + ms])
}

/** Texte d'une sortie IA joint à une notification : titre et changements (I5), cause et correction (I15). */
function noteText(task: AiNoteTask, output: Record<string, unknown> | null): string {
  const keys = task === 'diagnose-scan' ? ['summary', 'fix'] : task === 'summarize-veille' ? ['headline', 'week_summary'] : ['headline', 'changes']
  return keys.map(k => output?.[k]).filter((x): x is string => typeof x === 'string' && x.length > 0).join(' ')
}

/** Textes IA prêts (résumé I5 ou diagnostic I15), par analyse ; jamais pour un projet « aucun envoi à l'IA ». */
export async function aiNotes(db: Queryable, scanIds: string[], locale: 'fr' | 'en', task: AiNoteTask): Promise<Record<string, AiNote>> {
  if (!scanIds.length) return {}
  // 1.3.6 (W18) : le résumé de veille est transverse (sans projet) ; son entrée exclut déjà les projets « aucun envoi à l'IA ».
  const { rows } = await db.query<{ subject_id: string, output: Record<string, unknown> | null, model: string | null, model_digest: string | null }>(
    AI_NOTE_SUBJECT[task] === 'digest'
      ? `SELECT DISTINCT ON (t.subject_id) t.subject_id, t.output, t.model, t.model_digest FROM ai_tasks t
          WHERE t.kind = $3 AND t.subject_type = 'digest' AND t.status = 'done' AND t.output IS NOT NULL
            AND t.subject_id = ANY($1::text[])
          ORDER BY t.subject_id, (t.locale = $2) DESC, t.finished_at DESC NULLS LAST`
      : `SELECT DISTINCT ON (t.subject_id) t.subject_id, t.output, t.model, t.model_digest
       FROM ai_tasks t JOIN scans s ON s.id::text = t.subject_id JOIN projects p ON p.id = s.project_id
      WHERE t.kind = $3 AND t.subject_type = 'scan' AND t.status = 'done' AND t.output IS NOT NULL
        AND t.subject_id = ANY($1::text[]) AND NOT p.ai_opt_out
      ORDER BY t.subject_id, (t.locale = $2) DESC, t.finished_at DESC NULLS LAST`, [scanIds, locale, task])
  const out: Record<string, AiNote> = {}
  for (const r of rows) {
    const text = noteText(task, r.output)
    if (text) out[r.subject_id] = { text, model: r.model ?? '?', digest: r.model_digest }
  }
  return out
}

/** Une analyse dont le texte IA (résumé, diagnostic) est encore en file (moins de 5 minutes) : l'envoi attend un peu. */
async function summaryPending(db: Queryable, rows: DueRow[], deps: SenderDeps): Promise<boolean> {
  const byTask = new Map<AiNoteTask, string[]>()
  for (const r of rows) {
    const task = AI_NOTE_TASK[r.event]
    const subject = noteSubjectId(r.data)
    // 1.3.6 (W18) : le résumé de veille a déjà attendu son texte IA avant d'être déposé.
    if (!task || !subject || AI_NOTE_SUBJECT[task] === 'digest' || deps.now() - r.created_at.getTime() >= AI_WAIT_MS) continue
    byTask.set(task, [...(byTask.get(task) ?? []), subject])
  }
  if (!byTask.size || !(await deps.aiEnabled())) return false
  for (const [task, ids] of byTask) {
    const { rows: pending } = await db.query(
      `SELECT 1 FROM ai_tasks WHERE kind = $2 AND subject_type = $3 AND subject_id = ANY($1::text[])
          AND status IN ('queued', 'running') LIMIT 1`, [ids, task, AI_NOTE_SUBJECT[task]])
    if (pending.length) return true
  }
  return false
}

function groupKey(r: DueRow): string {
  return BURST_EVENTS.has(r.event) ? `${r.channel_id}|${r.event}|${CROSS_PROJECT_BURST.has(r.event as NotifyEvent) ? '*' : r.project_id ?? ''}|${r.user_id ?? ''}` : r.id
}

async function sendGroup(db: Queryable, group: DueRow[], deps: SenderDeps): Promise<keyof PassResult> {
  const ids = group.map(r => r.id)
  const first = group[0]!
  const ch = (await db.query<ChannelRow>(
    `SELECT id::text, kind, config, credential_id::text, enabled FROM notification_channels WHERE id = $1`, [first.channel_id])).rows[0]
  if (!ch) {
    await drop(db, ids, 'channel deleted')
    return 'dead'
  }
  if (!ch.enabled) {
    // Canal suspendu : l'envoi attend sa réactivation, 7 jours au plus.
    const expired = group.filter(r => deps.now() - r.created_at.getTime() > DISABLED_KEEP_MS).map(r => r.id)
    if (expired.length) await drop(db, expired, 'channel disabled')
    if (expired.length === ids.length) return 'dead'
    await postpone(db, ids.filter(id => !expired.includes(id)), 15 * 60_000, deps)
    return 'postponed'
  }
  let user: UserRow | undefined
  if (first.user_id) {
    user = (await db.query<UserRow>(`SELECT id::text, role, is_active, email, locale FROM users WHERE id = $1`, [first.user_id])).rows[0]
    if (!user || !user.is_active || !roleAllows(user.role, first.event) || (ch.kind === 'smtp' && !user.email)) {
      await drop(db, ids, 'recipient no longer allowed')
      return 'dead'
    }
  }
  const data = group.map(r => r.data).filter((d): d is NotifyData => !!d)
  if (!data.length) {
    await drop(db, ids, 'content missing')
    return 'dead'
  }
  if (await summaryPending(db, group, deps)) {
    await postpone(db, ids, 30_000, deps)
    return 'postponed'
  }
  let secret: string | null = null
  try {
    const url = await deps.consoleUrl()
    if (ch.kind === 'smtp') {
      const cfg = SmtpConfig.parse(ch.config)
      const locale = user?.locale ?? cfg.locale
      const ctx: RenderContext = { locale, consoleUrl: url, ai: await notesOf(db, data, first.event, locale, deps) }
      const to = user ? [user.email!] : cfg.to
      if (!to.length) {
        await drop(db, ids, 'no recipient')
        return 'dead'
      }
      secret = ch.credential_id ? (await decryptSecret(db, ch.credential_id)).value : null
      const mail = renderEmail(first.event, data, ctx)
      // Vue consolidée de la semaine : CSV complet joint, produit à l'envoi (jamais stocké).
      if (first.event === 'findings.weekly') mail.attachments = await weeklyAttachments(db, data, locale)
      await deps.sendEmail(cfg, secret, to, mail)
    }
    else if (isNativeKind(ch.kind)) {
      const locale = (ch.config as { locale?: 'fr' | 'en' } | null)?.locale === 'en' ? 'en' : 'fr'
      const ctx: RenderContext = { locale, consoleUrl: url, ai: await notesOf(db, data, first.event, locale, deps) }
      if (ch.kind !== 'syslog') {
        if (!ch.credential_id) throw new Error('channel secret missing')
        secret = (await decryptSecret(db, ch.credential_id)).value
      }
      const policy = await (deps.policy ?? appliancePolicy)()
      await sendNative({
        kind: ch.kind, config: ch.config, secret, event: first.event, group: data, ctx, deliveryId: first.id,
        hostname: policy.fqdn, policy, now: new Date(deps.now()),
      }, deps.native ?? defaultNativeTransports)
    }
    else {
      const cfg = WebhookConfig.parse(ch.config)
      if (!ch.credential_id) throw new Error('webhook secret missing')
      secret = (await decryptSecret(db, ch.credential_id)).value
      const timestamp = Math.floor(deps.now() / 1000)
      const ctx = { locale: cfg.locale, consoleUrl: url, ai: await notesOf(db, data, first.event, cfg.locale, deps), deliveryId: first.id, timestamp }
      const body = canonicalJson(webhookPayload(first.event, data, ctx))
      await deps.postWebhook(cfg, { ...webhookHeaders(secret, { event: first.event, deliveryId: first.id, timestamp, body }) }, body)
    }
    await db.query(`UPDATE notification_channels SET last_error = NULL WHERE id = $1 AND last_error IS NOT NULL`, [ch.id])
    return await finish(db, ids, true, null, deps)
  }
  catch (err) {
    const msg = safeError(err, secret)
    await db.query(`UPDATE notification_channels SET last_error = $2 WHERE id = $1`, [ch.id, msg])
    return await finish(db, ids, false, msg, deps)
  }
}

async function weeklyAttachments(db: Queryable, data: NotifyData[], locale: 'fr' | 'en'): Promise<NonNullable<RenderedEmail['attachments']>> {
  const out: NonNullable<RenderedEmail['attachments']> = []
  for (const d of data.slice(0, 5)) {
    const week = typeof d.facts?.week === 'string' ? d.facts.week : 'semaine'
    out.push({ filename: weeklyFileName(week, d.project?.slug ?? null), content: await weeklyCsv(db, d.project?.id ?? null, locale), contentType: 'text/csv; charset=utf-8' })
  }
  return out
}

function scanIdsOf(data: NotifyData[]): string[] {
  return data.map(d => noteSubjectId(d)).filter((x): x is string => typeof x === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x))
}

/** Texte IA joint à l'événement (AI_NOTE_TASK), par sujet ; sans connecteur, aucun (§ 3.5 : l'IA est masquée). */
async function notesOf(db: Queryable, data: NotifyData[], event: NotifyEvent, locale: 'fr' | 'en', deps: SenderDeps): Promise<Record<string, AiNote>> {
  const task = AI_NOTE_TASK[event]
  return task && (await deps.aiEnabled()) ? aiNotes(db, scanIdsOf(data), locale, task) : {}
}

/** Une passe : jusqu'à `limit` envois échus, regroupés par rafale. */
export async function deliverDue(db: Queryable, deps: SenderDeps = defaultDeps, limit = 50): Promise<PassResult> {
  const result: PassResult = { sent: 0, failed: 0, dead: 0, postponed: 0 }
  const rows = await claim(db, limit)
  const groups = new Map<string, DueRow[]>()
  for (const r of rows) {
    const k = groupKey(r)
    groups.set(k, [...(groups.get(k) ?? []), r])
  }
  for (const group of groups.values()) {
    try {
      result[await sendGroup(db, group, deps)] += 1
    }
    catch (err) {
      // Erreur de la base : l'envoi sera repris à la fin du bail.
      console.error(`[notify] delivery ${group[0]!.id}: ${(err as Error).message}`)
    }
  }
  return result
}
