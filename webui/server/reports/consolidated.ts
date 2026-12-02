// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vue consolidée (F16) des rapports et synthèses : un résultat d'un module
// d'analyse par IA ne compte qu'une fois confirmé par une personne (§ 3.5).
// Le filtre porte sur chaque membre d'un groupe recoupé, pas seulement sur
// son représentant : un problème confirmé par un scanner reste affiché même
// si le représentant du groupe est un résultat IA non confirmé, et un outil
// IA non confirmé n'est jamais compté parmi les outils qui le confirment.

import type { Queryable } from '../utils/db'
import type { FindingRow } from '../findings/triage'

export async function admissibleRows(db: Queryable, rows: FindingRow[]): Promise<FindingRow[]> {
  const ids = new Set<string>()
  for (const r of rows) {
    ids.add(r.id)
    for (const m of r.group?.members ?? []) ids.add(m.id)
  }
  if (!ids.size) return rows
  const bad = new Set((await db.query<{ id: string }>(
    `SELECT id::text FROM findings WHERE id = ANY($1::uuid[]) AND origin = 'ai' AND ai_confirmed_at IS NULL`, [[...ids]])).rows.map(x => x.id))
  if (!bad.size) return rows
  const out: FindingRow[] = []
  for (const r of rows) {
    const members = r.group?.members?.length ? r.group.members : [{ id: r.id, tool: r.tool, severity: r.severity, status: r.status }]
    const ok = members.filter(m => !bad.has(m.id))
    if (!ok.length) continue
    if (ok.length === members.length || !r.group) {
      out.push(r)
      continue
    }
    const tools = [...new Set(ok.map(m => m.tool))].sort((a, b) => a.localeCompare(b))
    out.push({ ...r, tool: bad.has(r.id) ? ok[0]!.tool : r.tool, group: { ...r.group, members: ok, tools, confirmations: tools.length, size: ok.length } })
  }
  return out
}
