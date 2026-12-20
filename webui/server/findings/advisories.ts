// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
/**
 * 1.3.0 (W15) : historique des avis d'un résultat de dépendance, lu dans les
 * changements publiés par la base OSV (advisory_events) : publication,
 * modification, retrait par la source, disparition de la base. Le drapeau
 * « retiré » suit exactement la règle du gate (identifiant de règle du
 * résultat présent dans advisories_withdrawn).
 */
import type { Queryable } from '../utils/db'

const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/
export const MAX_ADVISORY_EVENTS = 50

export interface AdvisoryEvent {
  advisory_id: string
  ecosystem: string
  change: 'new' | 'modified' | 'withdrawn' | 'removed'
  modified_at: string | null
  withdrawn_at: string | null
  seen_at: string
}

export interface FindingAdvisories {
  ids: string[]
  withdrawn: { advisory_id: string, ecosystem: string, withdrawn_at: string | null } | null
  events: AdvisoryEvent[]
  truncated: boolean
}

const iso = (d: Date | string | null) => (d === null ? null : new Date(d).toISOString())

/** null si le résultat n'existe pas. */
export async function findingAdvisories(db: Queryable, findingId: string): Promise<FindingAdvisories | null> {
  const f = await db.query<{ rule_id: string, vuln_ids: string[] | null }>(
    'SELECT rule_id, vuln_ids FROM findings WHERE id = $1', [findingId])
  const row = f.rows[0]
  if (!row) return null
  const ids = [...new Set([row.rule_id, ...(row.vuln_ids ?? [])])].filter(id => ADVISORY_ID.test(id)).slice(0, 50)
  if (!ids.length) return { ids, withdrawn: null, events: [], truncated: false }
  const [w, ev] = await Promise.all([
    db.query<{ advisory_id: string, ecosystem: string, withdrawn_at: Date | null }>(
      `SELECT advisory_id, ecosystem, withdrawn_at FROM advisories_withdrawn
        WHERE advisory_id = $1 ORDER BY ecosystem LIMIT 1`, [row.rule_id]),
    db.query<{ advisory_id: string, ecosystem: string, change: AdvisoryEvent['change'], modified_at: Date | null, withdrawn_at: Date | null, seen_at: Date }>(
      `SELECT advisory_id, ecosystem, change, modified_at, withdrawn_at, seen_at FROM advisory_events
        WHERE advisory_id = ANY($1::text[]) OR aliases && $1::text[]
        ORDER BY seen_at DESC, COALESCE(modified_at, seen_at) DESC, id DESC LIMIT $2`, [ids, MAX_ADVISORY_EVENTS + 1]),
  ])
  const wr = w.rows[0]
  return {
    ids,
    withdrawn: wr ? { advisory_id: wr.advisory_id, ecosystem: wr.ecosystem, withdrawn_at: iso(wr.withdrawn_at) } : null,
    events: ev.rows.slice(0, MAX_ADVISORY_EVENTS).map(e => ({
      advisory_id: e.advisory_id, ecosystem: e.ecosystem, change: e.change,
      modified_at: iso(e.modified_at), withdrawn_at: iso(e.withdrawn_at), seen_at: iso(e.seen_at)!,
    })),
    truncated: ev.rows.length > MAX_ADVISORY_EVENTS,
  }
}
