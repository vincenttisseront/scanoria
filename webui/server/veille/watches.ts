// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W17) : composants et éditeurs suivis par une personne. Ils
// s'ajoutent à ses fichiers (CODEOWNERS, F6) pour le filtre « les miens » de
// la page Veille et pour le public des alertes de veille (portée « mine »).
// Chacun ne gère que ses propres cibles.

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { purlType, watchName } from '#shared/veille'

export const MAX_WATCHES_PER_USER = 200

export const WatchCreate = z.strictObject({
  kind: z.enum(['component', 'vendor']),
  ecosystem: z.string().trim().min(1).max(32).nullable().default(null),
  name: z.string().trim().min(1).max(255),
})

export interface WatchView { id: string, kind: 'component' | 'vendor', ecosystem: string | null, name: string, created_at: string }

export class WatchError extends Error {
  constructor(public readonly code: string, public readonly status = 400) {
    super(code)
  }
}

export async function listWatches(db: Queryable, userId: number): Promise<WatchView[]> {
  const r = await db.query<WatchView>(
    `SELECT id::text, kind, ecosystem, name, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
       FROM veille_watches WHERE user_id = $1 ORDER BY kind, name, ecosystem NULLS FIRST`, [userId])
  return r.rows
}

/** Ajoute une cible (déjà suivie : rendue telle quelle). */
export async function addWatch(db: Queryable, userId: number, input: z.infer<typeof WatchCreate>, actor: AuditActor): Promise<WatchView> {
  const name = watchName(input.name)
  if (!name) throw new WatchError('E_INVALID_NAME')
  const ecosystem = input.ecosystem === null ? null : purlType(input.ecosystem)
  if (input.ecosystem !== null && !ecosystem) throw new WatchError('E_INVALID_ECOSYSTEM')
  const n = (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM veille_watches WHERE user_id = $1`, [userId])).rows[0]!.n
  const existing = await db.query<WatchView>(
    `SELECT id::text, kind, ecosystem, name, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
       FROM veille_watches WHERE user_id = $1 AND kind = $2 AND COALESCE(ecosystem, '') = COALESCE($3, '') AND name = $4`,
    [userId, input.kind, ecosystem, name])
  if (existing.rows[0]) return existing.rows[0]
  if (n >= MAX_WATCHES_PER_USER) throw new WatchError('E_TOO_MANY_WATCHES', 409)
  // Deux ajouts simultanés du même suivi : le second rend le premier (index unique).
  const r = await db.query<WatchView>(
    `INSERT INTO veille_watches (user_id, kind, ecosystem, name) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
     RETURNING id::text, kind, ecosystem, name, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at`,
    [userId, input.kind, ecosystem, name])
  if (!r.rows[0]) return (await db.query<WatchView>(
    `SELECT id::text, kind, ecosystem, name, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
       FROM veille_watches WHERE user_id = $1 AND kind = $2 AND COALESCE(ecosystem, '') = COALESCE($3, '') AND name = $4`,
    [userId, input.kind, ecosystem, name])).rows[0]!
  const w = r.rows[0]
  await writeAudit(db, { actor, action: 'veille.watch', outcome: 'success', targetType: 'veille-watch', targetId: w.id, details: { kind: w.kind, ecosystem: w.ecosystem, name: w.name } })
  return w
}

/** Retire une cible de la personne (celle d'un autre compte : introuvable). */
export async function removeWatch(db: Queryable, userId: number, id: string, actor: AuditActor): Promise<void> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) throw new WatchError('E_NOT_FOUND', 404)
  const r = await db.query<{ kind: string, name: string }>(`DELETE FROM veille_watches WHERE id = $1 AND user_id = $2 RETURNING kind, name`, [id, userId])
  if (!r.rows[0]) throw new WatchError('E_NOT_FOUND', 404)
  await writeAudit(db, { actor, action: 'veille.unwatch', outcome: 'success', targetType: 'veille-watch', targetId: id, details: r.rows[0] })
}
