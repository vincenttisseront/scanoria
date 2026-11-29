// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.9 (chantier D, J3) : quand un runner Scanoria est enregistré pour le dépôt
// d'un projet (portée = le dépôt ou son propriétaire), les modèles CI le
// proposent dans runs-on. GitHub : seulement pour un dépôt dont
// l'enregistrement est actif (la visibilité privée est vérifiée à
// l'enregistrement, puis tous les quarts d'heure).

import type { Queryable } from '../utils/db'

const LABEL_RE = /^[a-z0-9][a-z0-9_.-]{0,62}$/

/** Étiquettes du runner à proposer pour ce projet, ou undefined (runner d'origine). */
export async function runnerLabelsFor(db: Queryable, projectId: string, ci: 'github' | 'forgejo'): Promise<string[] | undefined> {
  const { rows } = await db.query<{ labels: string[] }>(
    `SELECT r.labels FROM runner_registrations r
       JOIN projects p ON p.forge_id = r.forge_id
       JOIN forges f ON f.id = r.forge_id
      WHERE p.id = $1 AND r.status = 'registered' AND f.kind = $2
        AND (lower(r.scope) = lower(p.repo_full_name) OR lower(r.scope) = lower(split_part(p.repo_full_name, '/', 1)))
      ORDER BY (lower(r.scope) = lower(p.repo_full_name)) DESC, r.registered_at DESC NULLS LAST, r.id
      LIMIT 1`, [projectId, ci])
  const row = rows[0]
  if (!row) return undefined
  const labels = (row.labels.length ? row.labels : ['scanoria']).filter(l => LABEL_RE.test(l))
  return labels.length ? labels : undefined
}
