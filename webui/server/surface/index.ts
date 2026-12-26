// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 53 (0.10, chantier E, I22) : cartographie de la surface d'attaque
// d'un projet pour un commit. buildAttackSurface lit la sortie du module
// surface-index (analyseur statique lancé dans le conteneur confiné d'une
// analyse, § 6.4 : rien n'est exécuté), la borne et la déduplique, l'enregistre
// dans attack_surfaces (une ligne par projet et commit), puis dépose la tâche
// IA « surface » qui en tire des PROPOSITIONS (cibles, chemins, profil,
// scénarios K10). Rien n'est jamais déclaré ici : une cible DAST n'existe que
// par un administrateur (§ 6.5). Sans connecteur IA, la cartographie statique
// reste enregistrée et affichée.

import { join } from 'node:path'
import type { Queryable } from '../utils/db'
import { readContainedFile, readResult, resultDir, resultsRoot } from '../scans/files'
import { loadWorkerConfig } from '../scans/config'
import { AI_PRIORITY, enqueueAiTask } from '../ai/enqueue'
import { recordPublicFiles } from '../online/version'
import { parseSurfaceSarif, SURFACE_MODULE, type SurfaceData } from './parse'

export { SURFACE_MODULE } from './parse'
export type { SurfaceData } from './parse'

const COMMIT_RE = /^[0-9a-f]{40}$/
const UUID_RE = /^[0-9a-f-]{36}$/
const MAX_SARIF_BYTES = 32 * 1024 * 1024

export interface BuildOptions {
  scansDir?: string
  /** Analyse dont la sortie est lue ; défaut : la plus récente du commit qui a lancé surface-index. */
  scanId?: string
}

export interface BuildResult {
  id: string
  /** false : la cartographie de ce commit existait déjà (dédupliquée par commit). */
  created: boolean
  ai_task_id: string | null
}

/** SARIF de surface-index d'une analyse, lu dans le dossier de résultats du runner ; null sinon. */
async function readSurfaceSarif(scansDir: string, jobId: string): Promise<unknown> {
  const res = await readResult(scansDir, jobId)
  if (res.kind !== 'ok') return null
  const m = res.result.modules.find(x => x.id === SURFACE_MODULE)
  const rel = m?.status === 'ok' ? m.outputs?.sarif : null
  if (typeof rel !== 'string') return null
  const raw = await readContainedFile(resultsRoot(scansDir), join(resultDir(scansDir, jobId), rel), MAX_SARIF_BYTES)
  if (!Buffer.isBuffer(raw)) return null
  try {
    return JSON.parse(raw.toString('utf8'))
  }
  catch {
    return null
  }
}

/** Cartographie d'une analyse ; null si elle n'en a pas. */
export async function readSurfaceOutput(scansDir: string, jobId: string, scanId: string): Promise<SurfaceData | null> {
  const doc = await readSurfaceSarif(scansDir, jobId)
  const data = doc ? parseSurfaceSarif(doc, scanId) : null
  // 1.6.18 : dépôt lancé pour ses seuls fichiers publics, sans rien à cartographier.
  return data && (data.languages.length || Object.values(data.totals).some(n => n > 0)) ? data : null
}

/**
 * Cartographie du commit (contrat 53). Rend null si aucune analyse de ce
 * commit n'a de sortie surface-index lisible. Ne lève que sur une erreur de
 * base de données.
 */
export async function buildAttackSurface(db: Queryable, projectId: string, commitSha: string, opts: BuildOptions = {}): Promise<BuildResult | null> {
  if (!UUID_RE.test(projectId) || !COMMIT_RE.test(commitSha)) return null
  const existing = await db.query<{ id: string, ai_task_id: string | null }>(
    'SELECT id::text, ai_task_id::text FROM attack_surfaces WHERE project_id = $1 AND commit_sha = $2', [projectId, commitSha])
  if (existing.rows[0]) {
    const aiTask = existing.rows[0].ai_task_id ?? await requestProposals(db, projectId, existing.rows[0].id)
    return { id: existing.rows[0].id, created: false, ai_task_id: aiTask }
  }
  const scans = await db.query<{ id: string, job_id: string }>(
    `SELECT s.id::text, s.job_id FROM scans s
      WHERE s.project_id = $1 AND s.commit_sha = $2 AND s.job_id IS NOT NULL AND ($3::uuid IS NULL OR s.id = $3::uuid)
        AND EXISTS (SELECT 1 FROM scan_modules m WHERE m.scan_id = s.id AND m.module_id = $4 AND m.status = 'ok')
      ORDER BY s.finished_at DESC NULLS LAST LIMIT 3`, [projectId, commitSha, opts.scanId && UUID_RE.test(opts.scanId) ? opts.scanId : null, SURFACE_MODULE])
  const scansDir = opts.scansDir ?? loadWorkerConfig().scansDir
  let data: SurfaceData | null = null
  for (const s of scans.rows) {
    data = await readSurfaceOutput(scansDir, s.job_id, s.id)
    if (data) break
  }
  if (!data) return null
  // K7 : un inventaire d'agents pour la même analyse signale une application LLM (scénarios K10).
  const inv = await db.query('SELECT 1 FROM agent_inventories WHERE scan_id = $1 AND project_id = $2 AND cardinality(frameworks) > 0', [data.scan_id, projectId])
  data.llm_hint = (inv.rowCount ?? 0) > 0
  const ins = await db.query<{ id: string }>(
    `INSERT INTO attack_surfaces (project_id, commit_sha, data) VALUES ($1, $2, $3)
     ON CONFLICT (project_id, commit_sha) DO NOTHING RETURNING id::text`, [projectId, commitSha, JSON.stringify(data)])
  const id = ins.rows[0]?.id
  if (!id) {
    // Une autre passe l'a enregistrée entre-temps : la sienne fait foi.
    const again = await db.query<{ id: string, ai_task_id: string | null }>(
      'SELECT id::text, ai_task_id::text FROM attack_surfaces WHERE project_id = $1 AND commit_sha = $2', [projectId, commitSha])
    return again.rows[0] ? { id: again.rows[0].id, created: false, ai_task_id: again.rows[0].ai_task_id } : null
  }
  return { id, created: true, ai_task_id: await requestProposals(db, projectId, id) }
}

/** Tâche IA « surface » (I22) ; null sans connecteur ou pour un projet « aucun envoi à l'IA ». */
export async function requestProposals(db: Queryable, projectId: string, surfaceId: string, opts: { requestedBy?: number, interactive?: boolean } = {}): Promise<string | null> {
  // Cloisonnement : la cartographie doit appartenir au projet (la tâche ne lirait rien, autant ne rien déposer).
  if (!UUID_RE.test(projectId) || !UUID_RE.test(surfaceId)) return null
  const own = await db.query('SELECT 1 FROM attack_surfaces WHERE id = $1 AND project_id = $2', [surfaceId, projectId])
  if (!own.rowCount) return null
  const task = await enqueueAiTask(db, {
    kind: 'map-surface', subjectType: 'surface', subjectId: surfaceId, projectId,
    priority: opts.interactive ? AI_PRIORITY.interactive : AI_PRIORITY.precompute, requestedBy: opts.requestedBy ?? null,
  })
  if (task) await db.query('UPDATE attack_surfaces SET ai_task_id = $2 WHERE id = $1 AND project_id = $3', [surfaceId, task, projectId])
  return task
}

/** Après le verdict d'une analyse (file d'analyses) : cartographie de son commit. Ne lève jamais. */
export async function recordAttackSurface(db: Queryable, input: { scanId: string, projectId: string, scansDir: string }): Promise<void> {
  try {
    const s = await db.query<{ commit_sha: string | null, job_id: string | null, release: boolean }>(
      `SELECT s.commit_sha, s.job_id, s.trigger = 'release' AS release FROM scans s JOIN projects p ON p.id = s.project_id
        WHERE s.id = $1 AND s.project_id = $2 AND p.archived_at IS NULL`, [input.scanId, input.projectId])
    const sha = s.rows[0]?.commit_sha
    // T9 : fichiers publics de la release, comparés ensuite à ceux de l'application en ligne.
    if (sha && s.rows[0]?.release && s.rows[0].job_id) await recordPublicFiles(db, input.projectId, sha, await readSurfaceSarif(input.scansDir, s.rows[0].job_id))
    if (sha) await buildAttackSurface(db, input.projectId, sha, { scansDir: input.scansDir, scanId: input.scanId })
  }
  catch (err) {
    console.error('[surface] not recorded:', (err as Error).message)
  }
}
