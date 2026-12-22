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
// Chaque analyse sautée est écrite dans le journal du worker, avec le commit
// et la date de l'analyse qui en dispense (principe 8).

import type { Queryable } from '../utils/db'
import type { ProjectRow } from './service'
import { projectClient } from './service'

export const RESCAN_AFTER_DAYS = 7

export type BranchState
  = | { unchanged: true, commit: string, scannedAt: Date }
    | { unchanged: false, commit: string | null }

/** Déclencheurs dont l'analyse couvre toute la branche (ni DAST, ni essai, ni vérification, ni re-corrélation). */
const FULL_TRIGGERS = ['manual', 'schedule', 'commit', 'webhook', 'api', 'release', 'replay']

/**
 * Commit et date de la dernière analyse complète d'une ref : déclencheur de
 * FULL_TRIGGERS, hors PR et hors incrémentale, avec le profil qu'une analyse
 * planifiée prendrait (profil nocturne G9, sinon profil du projet), et soit en
 * cours, soit terminée avec un verdict concluant (une analyse non concluante,
 * G12/G13/G16, ne dispense jamais de la suivante).
 */
export async function lastFullScan(db: Queryable, projectId: string, ref: string): Promise<{ commit: string | null, queuedAt: Date } | null> {
  const { rows } = await db.query<{ commit_sha: string | null, queued_at: Date | string }>(
    `SELECT s.commit_sha, s.queued_at FROM scans s
      WHERE s.project_id = $1 AND s.ref = $2 AND s.trigger = ANY($3::text[])
        AND NOT s.incremental AND s.pull_request IS NULL
        AND s.profile_id = (SELECT COALESCE(p.profile_nightly_id, p.profile_id) FROM projects p WHERE p.id = $1)
        AND (s.status IN ('queued', 'dispatched', 'running', 'ingesting')
             OR (s.status = 'done' AND s.verdict IN ('passed', 'failed')))
      ORDER BY s.queued_at DESC LIMIT 1`,
    [projectId, ref, FULL_TRIGGERS],
  )
  const r = rows[0]
  return r ? { commit: r.commit_sha, queuedAt: new Date(r.queued_at) } : null
}

/**
 * La branche a-t-elle changé depuis sa dernière analyse complète ?
 */
export async function branchState(
  db: Queryable,
  p: Pick<ProjectRow, 'id' | 'forge_id' | 'repo_full_name' | 'repo_url' | 'source_kind' | 'credential_id'>,
  ref: string,
  now: Date,
): Promise<BranchState> {
  let commit: string | null = null
  try {
    const access = await projectClient(db, p)
    if (access) commit = await access.client.latestCommit(access.fullName, ref)
  }
  catch {
    commit = null // forge injoignable, branche absente : on analyse
  }
  if (!commit) return { unchanged: false, commit: null }
  const last = await lastFullScan(db, p.id, ref)
  const fresh = last && now.getTime() - last.queuedAt.getTime() < RESCAN_AFTER_DAYS * 86_400_000
  return last && last.commit === commit && fresh ? { unchanged: true, commit, scannedAt: last.queuedAt } : { unchanged: false, commit }
}

/** Ligne de journal d'une analyse planifiée sautée (principe 8 : ce qui est décidé et pourquoi). */
export function logSkipped(kind: 'daily' | 'nightly', projectId: string, ref: string, state: Extract<BranchState, { unchanged: true }>): void {
  console.info(`[schedule] ${kind} ${projectId} ${ref}: unchanged since scan of ${state.commit.slice(0, 12)} at ${state.scannedAt.toISOString()}, skipped`)
}
