// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vue d'exécution en direct (1.0.8). Pendant une analyse, le runner réécrit
// results/<job>/progress.json toutes les deux secondes (phase, état, début,
// fin, durée, code d'erreur et nombre de résultats de chaque module) et la
// fin du journal de chaque module dans results/<job>/<module>/live.log,
// déjà masquée. La console les relit sans rien en stocker : la base ne
// change qu'à la fin de l'analyse, comme avant. Même méfiance qu'envers
// result.json : aucun lien suivi, tailles bornées, schéma validé.

import { join } from 'node:path'
import { z } from 'zod'
import { MODULE_ID_RE, UUID_V4_RE } from '#shared/schemas'
import { readContainedFile, resultDir, resultsRoot } from './files'
import { makeRedactor } from './redact'

const MAX_PROGRESS_BYTES = 256 * 1024
export const MAX_LIVE_LOG_BYTES = 64 * 1024
const ISO = z.string().max(40).regex(/^\d{4}-\d{2}-\d{2}T[\d:.]+(Z|[+-]\d{2}:?\d{2})$/)

const liveModule = z.object({
  id: z.string().regex(MODULE_ID_RE),
  status: z.string().max(32).regex(/^[a-z-]+$/).nullable().transform(s => s ?? 'pending'),
  started_at: ISO.nullable().optional().catch(null),
  finished_at: ISO.nullable().optional().catch(null),
  duration_ms: z.number().int().min(0).max(7 * 86_400_000).optional().catch(undefined),
  results: z.number().int().min(0).max(10_000_000).optional().catch(undefined),
  reused: z.boolean().optional().catch(undefined),
  error: z.object({ code: z.string().max(64).regex(/^[A-Z0-9_]+$/), class: z.string().max(16).regex(/^[a-z]*$/) }).optional().catch(undefined),
})

const liveProgressSchema = z.object({
  schema: z.literal(1),
  phase: z.enum(['source', 'modules']).optional().catch(undefined),
  updated_at: ISO.optional().catch(undefined),
  modules: z.array(liveModule).max(128),
})

export type LiveModule = z.infer<typeof liveModule>
export interface LiveProgress {
  phase: 'source' | 'modules' | null
  updated_at: string | null
  modules: LiveModule[]
}

/** progress.json d'une tâche en cours ; null s'il manque ou est invalide. */
export async function readLiveProgress(scansDir: string, jobId: string): Promise<LiveProgress | null> {
  if (!UUID_V4_RE.test(jobId)) return null
  const raw = await readContainedFile(resultsRoot(scansDir), join(resultDir(scansDir, jobId), 'progress.json'), MAX_PROGRESS_BYTES)
  if (!raw || raw === 'too-large' || raw === 'not-regular') return null
  try {
    const parsed = liveProgressSchema.safeParse(JSON.parse(raw.toString('utf8')))
    if (!parsed.success) return null
    return { phase: parsed.data.phase ?? null, updated_at: parsed.data.updated_at ?? null, modules: parsed.data.modules }
  }
  catch {
    return null
  }
}

/**
 * Fin du journal d'un module, telle que le runner l'a écrite (masquée avec
 * les secrets de la source) ; le masquage commun est repassé ici.
 */
export async function readLiveLog(scansDir: string, jobId: string, moduleId: string): Promise<string | null> {
  if (!UUID_V4_RE.test(jobId) || !MODULE_ID_RE.test(moduleId)) return null
  const raw = await readContainedFile(resultsRoot(scansDir), join(resultDir(scansDir, jobId), moduleId, 'live.log'), MAX_LIVE_LOG_BYTES)
  if (!raw || raw === 'not-regular') return null
  if (raw === 'too-large') return null
  return makeRedactor([])(raw.toString('utf8'))
}
