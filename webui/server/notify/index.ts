// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 43 : notify(db, { event, projectId?, dedupKey, data }).
// L'appel ne bloque jamais et ne lève jamais : il enregistre un envoi par
// abonnement concerné (notification_deliveries) et rend la main. Le processus
// de fond (sender.ts) envoie, relance avec recul et abandonne après 20 essais.
// - data est un objet structuré (render.ts, NotifyData), jamais un texte déjà
//   mis en forme ; toute chaîne est masquée (forme d'un secret à la place de
//   sa valeur, § 3.5) avant d'être enregistrée ;
// - un destinataire personnel ne reçoit que ce que son rôle lui permet de voir ;
// - une même dedupKey n'est envoyée qu'une fois par canal et par destinataire ;
// - un événement en rafale est regroupé par fenêtre de 10 minutes ;
// - 1.3.2 (W17) : un abonnement personnel de portée « mine » ne reçoit que les
//   événements dont il fait partie du public (audience : responsables des
//   fichiers touchés d'après CODEOWNERS, personnes qui suivent le composant).

import { createHash } from 'node:crypto'
import type { Queryable } from '../utils/db'
import { redactText } from '../ai/redact'
import { BURST_EVENTS, BURST_WINDOW_MS, CROSS_PROJECT_BURST, NOTIFY_EVENTS, roleAllows, type NotifyData, type NotifyEvent } from './render'
import { canonicalJson } from './signature'

export type { NotifyData, NotifyEvent, NotifyItem } from './render'
export { NOTIFY_EVENTS } from './render'

export interface NotifyInput {
  event: NotifyEvent
  projectId?: string | null
  /** Clé de déduplication : un seul envoi par canal et par destinataire (200 caractères au plus). */
  dedupKey: string
  data: NotifyData
  /** Instant de l'événement : un abonnement créé après lui ne le reçoit pas (pas d'arriéré). */
  occurredAt?: Date
  /** 1.3.2 : l'appelant reprend lui-même un envoi en échec (sinon : journalisé, 0). */
  throwOnError?: boolean
  /**
   * Portée exacte : seuls les abonnements de ce projet (ou, sans projet, les
   * abonnements à toute l'appliance) reçoivent l'envoi. Sert aux synthèses
   * produites une fois par portée (vue consolidée de la semaine).
   */
  exactScope?: boolean
  /** W17 : comptes concernés ; seuls eux reçoivent l'envoi par un abonnement de portée « mine ». */
  audience?: number[]
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const MAX_DATA_BYTES = 60_000

interface Target { channel_id: string, kind: string, user_id: string | null, role: string | null, is_active: boolean | null, email: string | null }

const LINK_RE = /^\/[A-Za-z0-9/_.~%=&?-]{0,400}$/

/**
 * Masque les secrets de toutes les chaînes, sauf les identifiants (UUID
 * entiers) et le chemin de console : construits par l'appliance, ils ne
 * portent aucun secret et le masquage agressif les prendrait pour des jetons.
 */
function redactData(v: unknown, key = ''): unknown {
  if (typeof v === 'string') {
    if (UUID_RE.test(v) || (key === 'link' && LINK_RE.test(v))) return v
    return redactText(v).text
  }
  if (Array.isArray(v)) return v.map(x => redactData(x))
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, redactData(x, k)]))
  return v
}

/** Données bornées et masquées ; null si elles ne tiennent pas dans un envoi. */
export function prepareData(data: NotifyData): NotifyData | null {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null
  const value = redactData(structuredClone(data)) as NotifyData
  const items = Array.isArray(value.items) ? value.items.slice(0, 50) : undefined
  const out: NotifyData = { ...value, ...(items ? { items } : {}) }
  return Buffer.byteLength(JSON.stringify(out), 'utf8') <= MAX_DATA_BYTES ? out : { ...out, items: items?.slice(0, 5) }
}

/** Empreinte du contenu enregistré (le contenu lui-même est effacé après l'envoi). */
export function payloadSha256(event: string, data: NotifyData): string {
  return createHash('sha256').update(canonicalJson({ event, data })).digest('hex')
}

/**
 * Contrat 43. Rend le nombre d'envois enregistrés (0 si personne n'est
 * abonné, si la clé est déjà connue, ou en cas d'erreur, journalisée).
 */
export async function notify(db: Queryable, input: NotifyInput): Promise<number> {
  try {
    if (!(NOTIFY_EVENTS as readonly string[]).includes(input.event)) return 0
    if (typeof input.dedupKey !== 'string' || !input.dedupKey || input.dedupKey.length > 200) return 0
    const projectId = input.projectId && UUID_RE.test(input.projectId) ? input.projectId : null
    const data = prepareData(input.data)
    if (!data) return 0
    const at = input.occurredAt ?? new Date()
    const audience = (input.audience ?? []).filter(n => Number.isSafeInteger(n) && n > 0).slice(0, 5000)
    const { rows } = await db.query<Target>(
      `SELECT DISTINCT s.channel_id::text, c.kind, s.user_id::text, u.role, u.is_active, u.email
         FROM notification_subscriptions s
         JOIN notification_channels c ON c.id = s.channel_id AND c.enabled
         LEFT JOIN users u ON u.id = s.user_id
        WHERE s.event = $1 AND (CASE WHEN $4::boolean THEN s.project_id IS NOT DISTINCT FROM $2::uuid ELSE (s.project_id IS NULL OR s.project_id = $2) END)
          -- L'instant de l'événement vient de JavaScript (à la milliseconde) : un abonnement
          -- créé dans la même milliseconde, juste avant, ne doit pas être écarté.
          AND date_trunc('milliseconds', s.created_at) <= $3
          AND (s.scope = 'all' OR s.user_id = ANY($5::bigint[]))`,
      [input.event, projectId, at, input.exactScope === true, audience])
    const sha = payloadSha256(input.event, data)
    let n = 0
    for (const t of rows) {
      if (t.user_id !== null && (!t.is_active || !roleAllows(t.role ?? '', input.event) || (t.kind === 'smtp' && !t.email))) continue
      const burst = BURST_EVENTS.has(input.event)
      const r = await db.query(
        `INSERT INTO notification_deliveries (channel_id, event, dedup_key, project_id, user_id, data, payload_sha256, next_attempt_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 CASE WHEN $8 THEN COALESCE((
                   SELECT min(d.created_at) + make_interval(secs => $9)
                     FROM notification_deliveries d
                    WHERE d.channel_id = $1 AND d.event = $2 AND ($10 OR d.project_id IS NOT DISTINCT FROM $4)
                      AND d.user_id IS NOT DISTINCT FROM $5 AND d.created_at > now() - make_interval(secs => $9)), now())
                 ELSE now() END)
         ON CONFLICT (channel_id, dedup_key, COALESCE(user_id, 0)) DO NOTHING`,
        [t.channel_id, input.event, input.dedupKey, projectId, t.user_id, JSON.stringify(data), sha, burst, BURST_WINDOW_MS / 1000, CROSS_PROJECT_BURST.has(input.event)])
      n += r.rowCount ?? 0
    }
    if (n) wake()
    return n
  }
  catch (err) {
    if (input?.throwOnError) throw err
    console.error(`[notify] ${input?.event ?? '?'}: not recorded: ${(err as Error).message}`)
    return 0
  }
}

// Réveil du processus de fond (sender.ts) sans attendre son intervalle.
let waker: (() => void) | null = null
export function onNotifyWake(fn: (() => void) | null): void {
  waker = fn
}
function wake(): void {
  if (waker) queueMicrotask(waker)
}
