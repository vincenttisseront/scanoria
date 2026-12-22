// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Quota des lancements d'analyse par jeton (M5) : lancement, relance et envoi
// de code local se partagent les mêmes 20 par heure.

import type pg from 'pg'
import { withTransaction } from '../utils/db'

export const SCANS_PER_HOUR = 20

export interface ScanSlot {
  /** Rattache la place à l'analyse créée. */
  use: (scanId: string) => Promise<void>
  /** Une demande refusée ne consomme pas le quota. */
  release: () => Promise<void>
}

/** null si le quota est atteint. */
export async function reserveScanSlot(db: pg.Pool, tokenId: string): Promise<ScanSlot | null> {
  // Quota réservé sous verrou par jeton, dans une transaction courte qui ne tient qu'une connexion :
  // deux appels simultanés ne le dépassent pas, et la suite prend la sienne après le COMMIT.
  const id = await withTransaction(db, async (c) => {
    // Attente bornée : au-delà, l'appel échoue (E_INTERNAL) plutôt que de tenir la connexion.
    await c.query(`SET LOCAL lock_timeout = '5s'`)
    await c.query(`SELECT pg_advisory_xact_lock(hashtext('scanoria.mcp-scan:' || $1::text))`, [tokenId])
    const n = await c.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM mcp_scan_requests WHERE token_id = $1 AND at > now() - interval '1 hour'`, [tokenId])
    if ((n.rows[0]?.n ?? 0) >= SCANS_PER_HOUR) return null
    const ins = await c.query<{ id: string }>('INSERT INTO mcp_scan_requests (token_id) VALUES ($1) RETURNING id::text', [tokenId])
    return ins.rows[0]!.id
  })
  if (id === null) return null
  return {
    use: async (scanId) => { await db.query('UPDATE mcp_scan_requests SET scan_id = $2 WHERE id = $1', [id, scanId]) },
    release: async () => { await db.query('DELETE FROM mcp_scan_requests WHERE id = $1', [id]) },
  }
}
