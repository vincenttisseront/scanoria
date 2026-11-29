// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Passe périodique des runners CI (0.9, chantier D) : résultats du helper
// rangés à chaque passage, visibilité des portées GitHub relue toutes les
// 15 minutes (dépôts privés seulement, § 8).

import type { Queryable } from '../utils/db'
import type { ConsoleConfig } from '../utils/config'
import { applyRunnerResults, recheckVisibility, type RunnerDeps } from './registrations'
import { SYSTEM_REQUESTER } from '../sbom/dates'

export const VISIBILITY_EVERY_MS = 15 * 60_000
let lastVisibility = 0

export async function runnersPass(db: Queryable, cfg: ConsoleConfig, opts: { now?: number, deps?: RunnerDeps, force?: boolean } = {}): Promise<{ applied: number, refused: number }> {
  const applied = await applyRunnerResults(db)
  const now = opts.now ?? Date.now()
  let refused = 0
  if (opts.force || now - lastVisibility >= VISIBILITY_EVERY_MS) {
    lastVisibility = now
    refused = await recheckVisibility(db, { cfg, requester: SYSTEM_REQUESTER, deps: opts.deps })
  }
  return { applied, refused }
}
