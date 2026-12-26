// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T2 (1.6.2) : écarts entre un test d'une application et le précédent. Outil
// par outil, chacun comparé à son dernier test qui a atteint l'application dans
// le même mode, avec une vue au moins aussi large : ce qu'une page de connexion
// cachait n'est pas « apparu » quand elle s'ouvre. Un résultat n'est dit « disparu » que si l'outil a vu toute
// l'application : ce qu'une protection cache n'est pas corrigé.

import type { Queryable } from '../utils/db'
import { UUID_V4_RE } from '#shared/schemas'
import { accessConclusive, type AccessState, type ChangeItem, type OnlineChanges } from '#shared/online'

export const CHANGE_ITEMS = 100
const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

interface ModuleRow { module_id: string, state: AccessState, held: boolean, ok: boolean, previous: string | null }
interface FindingRow extends ChangeItem { side: 'now' | 'before' }

const bySeverity = (a: ChangeItem, b: ChangeItem) =>
  (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) || a.tool.localeCompare(b.tool) || a.title.localeCompare(b.title) || a.id.localeCompare(b.id)

export async function changesOf(db: Queryable, targetId: string, scanId: string): Promise<OnlineChanges | null> {
  if (!UUID_V4_RE.test(scanId) || !UUID_V4_RE.test(targetId)) return null
  const scan = (await db.query<{ status: string }>(
    'SELECT status FROM scans WHERE id = $1 AND dast_target_id = $2 AND dast_cves IS NULL', [scanId, targetId])).rows[0]
  if (!scan) return null
  const { rows: modules } = await db.query<ModuleRow>(
    `SELECT a.module_id, a.state, (a.detail->'session'->>'during') IS DISTINCT FROM 'false' AS held, COALESCE(m.status = 'ok', false) AS ok,
            (SELECT ps.id::text FROM scans ps
               JOIN dast_access pa ON pa.scan_id = ps.id AND pa.module_id = a.module_id AND (pa.state = 'reached' OR pa.state = a.state)
               JOIN scan_modules pm ON pm.scan_id = ps.id AND pm.module_id = a.module_id AND pm.status = 'ok'
              WHERE ps.dast_target_id = s.dast_target_id AND ps.dast_mode IS NOT DISTINCT FROM s.dast_mode AND ps.status = 'done' AND ps.dast_cves IS NULL
                AND (ps.queued_at, ps.number) < (s.queued_at, s.number)
              ORDER BY ps.queued_at DESC, ps.number DESC LIMIT 1) AS previous
       FROM dast_access a JOIN scans s ON s.id = a.scan_id
       LEFT JOIN scan_modules m ON m.scan_id = a.scan_id AND m.module_id = a.module_id
      WHERE a.scan_id = $1 ORDER BY a.module_id`, [scanId])
  const out: OnlineChanges = { scan_id: scanId, introduced: [], gone: [], introduced_total: 0, gone_total: 0, compared: [], not_compared: [] }
  for (const m of modules) {
    if (!m.ok || !accessConclusive(m.state)) out.not_compared.push({ module_id: m.module_id, reason: 'not-reached' })
    else if (!m.previous) out.not_compared.push({ module_id: m.module_id, reason: 'first-test' })
    else {
      // Session du compte de test jamais revérifiée pendant le test : une absence ne prouve rien.
      const whole = m.state === 'reached' && m.held
      out.compared.push({ module_id: m.module_id, previous_scan_id: m.previous, complete: whole })
      const { rows } = await db.query<FindingRow>(
        `SELECT f.id::text, f.tool, f.rule_id, f.severity, f.title, f.path, CASE WHEN n.finding_id IS NOT NULL THEN 'now' ELSE 'before' END AS side
           FROM (SELECT finding_id FROM scan_findings WHERE scan_id = $1) n
           FULL JOIN (SELECT finding_id FROM scan_findings WHERE scan_id = $2) b USING (finding_id)
           JOIN findings f ON f.id = finding_id
          WHERE f.tool = $3 AND f.category = 'dast' AND f.status <> 'false-positive' AND (n.finding_id IS NULL OR b.finding_id IS NULL)`,
        [scanId, m.previous, m.module_id])
      for (const { side, ...f } of rows) {
        if (side === 'now') out.introduced.push(f)
        else if (whole) out.gone.push(f)
      }
    }
  }
  out.introduced_total = out.introduced.length
  out.gone_total = out.gone.length
  out.introduced = out.introduced.sort(bySeverity).slice(0, CHANGE_ITEMS)
  out.gone = out.gone.sort(bySeverity).slice(0, CHANGE_ITEMS)
  return out
}
