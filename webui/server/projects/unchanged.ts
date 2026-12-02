// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Planification intelligente : une analyse planifiée (quotidienne ou nocturne)
// ne se lance que si la branche a changé depuis sa dernière analyse complète.
// Aucun réglage : le commit de la branche est lu par l'API de la forge ; s'il
// ne peut pas l'être (pas d'accès à la forge, forge injoignable), l'analyse
// part comme avant (dans le doute, on analyse).
//
// Une analyse du même commit est tout de même relancée au bout de
// RESCAN_AFTER_DAYS jours : un module installé depuis (G7) ou une règle
// modifiée (G4) y entre ainsi. Les bases plus récentes, elles, n'ont pas
// besoin de réanalyse : la re-corrélation F3 recompare déjà les SBOM.

import type { Queryable } from '../utils/db'
import type { ProjectRow } from './service'
import { projectClient } from './service'

export const RESCAN_AFTER_DAYS = 7

export type BranchState
  = | { unchanged: true, commit: string }
    | { unchanged: false, commit: string | null }

/** Commit et date de la dernière analyse complète (hors PR, hors incrémentale, non annulée, sans erreur) d'une ref. */
export async function lastFullScan(db: Queryable, projectId: string, ref: string): Promise<{ commit: string | null, queuedAt: Date } | null> {
  const { rows } = await db.query<{ commit_sha: string | null, queued_at: Date | string }>(
    `SELECT commit_sha, queued_at FROM scans
      WHERE project_id = $1 AND ref = $2 AND status NOT IN ('cancelled', 'error')
        AND NOT incremental AND pull_request IS NULL
      ORDER BY queued_at DESC LIMIT 1`,
    [projectId, ref],
  )
  const r = rows[0]
  return r ? { commit: r.commit_sha, queuedAt: new Date(r.queued_at) } : null
}

/**
 * La branche a-t-elle changé depuis sa dernière analyse complète ?
 * `latest` : commit déjà connu de la tête de branche (sinon lu par la forge).
 */
export async function branchState(
  db: Queryable,
  p: Pick<ProjectRow, 'id' | 'forge_id' | 'repo_full_name' | 'repo_url' | 'source_kind'>,
  ref: string,
  now: Date,
  latest?: string | null,
): Promise<BranchState> {
  let commit = latest ?? null
  if (!commit) {
    try {
      const access = await projectClient(db, p)
      if (access) commit = await access.client.latestCommit(access.fullName, ref)
    }
    catch {
      commit = null // forge injoignable, branche absente : on analyse
    }
  }
  if (!commit) return { unchanged: false, commit: null }
  const last = await lastFullScan(db, p.id, ref)
  const fresh = last && now.getTime() - last.queuedAt.getTime() < RESCAN_AFTER_DAYS * 86_400_000
  return last?.commit === commit && fresh ? { unchanged: true, commit } : { unchanged: false, commit }
}
