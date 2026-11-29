// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I22 (0.10, chantier E) : vue de l'onglet « Surface » d'un projet, en
// lecture seule. Dernière cartographie statique (attack_surfaces), dernières
// propositions de l'IA si le connecteur est actif (sortie de map-surface,
// marquée IA avec le modèle et son empreinte), et cibles DAST déjà déclarées
// pour le projet (une proposition déjà déclarée est signalée comme telle).
// Rien n'est déclaré ici : le bouton « déclarer cette cible » ouvre la modale
// du chantier A, réservée à un administrateur.

import type { Queryable } from '../utils/db'
import { connectorEnabled } from '../ai/enqueue'
import { SURFACE_TASK, MapSurfaceOutput } from '../ai/tasks/surface'
import type { SurfaceData } from './parse'

const TS = (c: string) => `to_char(${c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export interface SurfaceView {
  surface: { id: string, commit_sha: string, created_at: string, data: SurfaceData } | null
  ai: {
    connector: boolean
    opt_out: boolean
    status: 'none' | 'queued' | 'running' | 'done' | 'error' | 'skipped'
    task_id: string | null
    output: MapSurfaceOutput | null
    model: string | null
    model_digest: string | null
    finished_at: string | null
  }
  targets: { id: string, name: string, url: string, state: string, kind: string, created_via: string }[]
}

export async function surfaceView(db: Queryable, projectId: string, locale: 'fr' | 'en' = 'fr'): Promise<SurfaceView> {
  const p = await db.query<{ ai_opt_out: boolean }>('SELECT ai_opt_out FROM projects WHERE id = $1', [projectId])
  const s = await db.query<{ id: string, commit_sha: string, created_at: string, data: SurfaceData }>(
    `SELECT a.id::text, a.commit_sha, ${TS('a.created_at')} AS created_at, a.data FROM attack_surfaces a
      WHERE a.project_id = $1 ORDER BY a.created_at DESC, a.id LIMIT 1`, [projectId])
  const surface = s.rows[0] ?? null
  const connector = await connectorEnabled().catch(() => false)
  const optOut = p.rows[0]?.ai_opt_out === true
  const ai: SurfaceView['ai'] = { connector, opt_out: optOut, status: 'none', task_id: null, output: null, model: null, model_digest: null, finished_at: null }
  if (surface && connector && !optOut) {
    const t = await db.query<{ id: string, status: SurfaceView['ai']['status'], output: unknown, model: string | null, model_digest: string | null, finished_at: string | null }>(
      `SELECT id::text, status, output, model, model_digest, ${TS('finished_at')} AS finished_at FROM ai_tasks
        WHERE kind = $1 AND subject_type = 'surface' AND subject_id = $2 AND project_id = $3
        ORDER BY (status = 'done') DESC, (locale = $4) DESC, created_at DESC LIMIT 1`, [SURFACE_TASK, surface.id, projectId, locale])
    const row = t.rows[0]
    if (row) {
      // Sortie revalidée à la lecture : une ligne modifiée en base n'est jamais affichée à moitié.
      const out = row.status === 'done' ? MapSurfaceOutput.safeParse(row.output) : null
      ai.status = row.status === 'done' && !out?.success ? 'error' : row.status
      ai.task_id = row.id
      ai.output = out?.success ? out.data : null
      ai.model = row.model
      ai.model_digest = row.model_digest
      ai.finished_at = row.finished_at
    }
  }
  const targets = await db.query<SurfaceView['targets'][number]>(
    `SELECT id::text, name, url, state, kind, created_via FROM dast_targets
      WHERE project_id = $1 AND state <> 'removed' ORDER BY created_at DESC LIMIT 50`, [projectId])
  return { surface, ai, targets: targets.rows }
}
