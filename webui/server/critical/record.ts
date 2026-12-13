// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) : enregistrement des zones critiques d'une analyse, après son
// verdict (scans/worker.ts) ; depuis la 1.2.2 (P3), juste AVANT lui, pour
// que les règles facultatives du gate (critical_*) lisent le calcul. Lit, sans rien exécuter, ce que le runner a
// laissé dans results/<tâche>/ : la liste des fichiers de l'arbre
// (paths.txt, scanoria.treeindex), la sortie de surface-index et l'index de
// reach-index ; et la clé « critical » de la dernière configuration valide du
// projet (.scanoria.yml). N'influence le verdict que par les règles critical_*
// du gate, inactives par défaut ; ne lève jamais.

import { join } from 'node:path'
import type pg from 'pg'
import { withTransaction, type Queryable } from '../utils/db'
import { readContainedFile, readResult, resultDir, resultsRoot } from '../scans/files'
import { readScanIndex } from '../ai/reach'
import { readSurfaceOutput } from '../surface/index'
import { parseConfigState } from '../config/refresh'
import { computeCritical, type CriticalConfig, type FindingInput } from './compute'
import { computeAttackPaths, type AttackPath } from './paths'
import { computeChains, type ChainFinding, type ChainRow } from './chains'
import { intelJoin } from '../intel/lookup'

export const TREE_PATHS_FILE = 'paths.txt'
/** Mêmes bornes que le runner (treeindex.py). */
export const MAX_TREE_PATHS = 50_000
export const MAX_TREE_BYTES = 4 * 1024 * 1024

/** Liste des fichiers de l'arbre écrite par le runner ; null si absente, refusée ou trop grande. */
export async function readTreePaths(scansDir: string, jobId: string): Promise<string[] | null> {
  return (await readTree(scansDir, jobId))?.paths ?? null
}

/** Liste et indicateur de troncature (borne du runner atteinte : liste incomplète, G15). */
export async function readTree(scansDir: string, jobId: string): Promise<{ paths: string[], truncated: boolean } | null> {
  const raw = await readContainedFile(resultsRoot(scansDir), join(resultDir(scansDir, jobId), TREE_PATHS_FILE), MAX_TREE_BYTES)
  if (!Buffer.isBuffer(raw)) return null
  const out: string[] = []
  const lines = raw.toString('utf8').split('\n').filter(Boolean)
  for (const line of lines) {
    if (line.length > 1024 || line.includes('\0') || line.startsWith('/') || line.split('/').includes('..')) continue
    out.push(line)
    if (out.length >= MAX_TREE_PATHS) break
  }
  return { paths: out, truncated: lines.length >= MAX_TREE_PATHS || raw.length >= MAX_TREE_BYTES - 1024 }
}

export interface RecordInput {
  scanId: string
  projectId: string
  scansDir: string
}

/** Calcule et range les zones critiques d'une analyse terminée. Ne lève jamais. */
export async function recordCriticality(db: pg.Pool, input: RecordInput): Promise<boolean> {
  try {
    const s = await db.query<{ job_id: string | null, commit_sha: string | null, config_state: unknown }>(
      `SELECT s.job_id, s.commit_sha, p.config_state FROM scans s JOIN projects p ON p.id = s.project_id
        WHERE s.id = $1 AND s.project_id = $2`, [input.scanId, input.projectId])
    const row = s.rows[0]
    if (!row?.job_id) return false
    const res = await readResult(input.scansDir, row.job_id)
    if (res.kind !== 'ok' || res.result.source.kind === 'sbom' || res.result.source.kind === 'image') return false
    const [tree, surface, reach] = await Promise.all([
      readTree(input.scansDir, row.job_id),
      readSurfaceOutput(input.scansDir, row.job_id, input.scanId),
      readScanIndex(input.scansDir, row.job_id),
    ])
    // Le fichier du dépôt ne peut qu'ajouter des zones (jamais en retirer : voir repo-config.ts).
    // Seulement s'il a été lu au commit analysé (G11) : une analyse d'un ancien commit n'hérite
    // pas d'un ajout plus récent.
    const state = parseConfigState(row.config_state)
    const fileAdd = state && row.commit_sha && state.config_key === row.commit_sha
      ? (state.config as { critical?: CriticalConfig } | null)?.critical?.add
      : undefined
    const config: CriticalConfig | null = fileAdd?.length ? { add: fileAdd } : null
    const f = await db.query<FindingInput & ChainFinding>(
      `SELECT f.id, f.path, f.category, f.package, f.tool, f.rule_id, f.severity, f.cwe, f.secret_type, f.owners,
              round(intel.epss::numeric, 6)::float8 AS epss, intel.kev
         FROM findings f ${intelJoin('f')}
        WHERE f.project_id = $1 AND f.last_scan_id = $2 ORDER BY f.id`,
      [input.projectId, input.scanId])
    const out = computeCritical({ paths: tree?.paths ?? null, surface, reach, config, findings: f.rows })
    out.coverage.tree_truncated = !!tree?.truncated
    // P2 : chemins d'attaque, même entrée, même analyse.
    const attack = computeAttackPaths({ surface, reach, findings: f.rows })
    out.coverage.paths = attack.coverage
    // P3 : chaînes toxiques, à partir des zones et des chemins ci-dessus.
    const chains = computeChains({ findings: f.rows, scores: out.findings, paths: attack.paths, counts: out.counts, tree: tree?.paths ?? null })
    out.coverage.chains = chains.coverage

    await withTransaction(db, async (q) => {
      await writeRun(q, input, out)
      await writePaths(q, input.scanId, attack.paths)
      await writeChains(q, input.scanId, chains.chains)
    })
    return true
  }
  catch (err) {
    console.error('[critical] not recorded:', (err as Error).message)
    return false
  }
}

async function writePaths(db: Queryable, scanId: string, paths: AttackPath[]): Promise<void> {
  if (!paths.length) return
  await db.query(
    `INSERT INTO critical_paths (scan_id, finding_id, rank, kind, entry, chain, target)
     SELECT $1, u.id, u.rank, u.kind, u.entry::jsonb, ARRAY(SELECT jsonb_array_elements_text(u.chain::jsonb)), u.target
       FROM unnest($2::uuid[], $3::smallint[], $4::text[], $5::text[], $6::text[], $7::text[])
         AS u (id, rank, kind, entry, chain, target)`,
    [scanId, paths.map(p => p.finding_id), paths.map(p => p.rank), paths.map(p => p.kind),
      paths.map(p => JSON.stringify(p.entry)), paths.map(p => JSON.stringify(p.chain)), paths.map(p => p.target.slice(0, 1024))])
}

async function writeChains(db: Queryable, scanId: string, chains: ChainRow[]): Promise<void> {
  if (!chains.length) return
  await db.query(
    `INSERT INTO critical_chains (scan_id, finding_id, chain, evidence)
     SELECT $1, u.id, u.chain, u.evidence::jsonb
       FROM unnest($2::uuid[], $3::text[], $4::text[]) AS u (id, chain, evidence)`,
    [scanId, chains.map(c => c.finding_id), chains.map(c => c.chain), chains.map(c => JSON.stringify(c.evidence))])
}

async function writeRun(db: Queryable, input: RecordInput, out: ReturnType<typeof computeCritical>): Promise<void> {
  await db.query('DELETE FROM critical_runs WHERE scan_id = $1', [input.scanId])
  await db.query(
    `INSERT INTO critical_runs (scan_id, project_id, counts, coverage, truncated) VALUES ($1, $2, $3, $4, $5)`,
    [input.scanId, input.projectId, JSON.stringify(out.counts), JSON.stringify(out.coverage), out.truncated])
  if (out.zones.length) {
    await db.query(
      `INSERT INTO critical_zones (scan_id, zone, path, purl, signal, source)
       SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])`,
      [input.scanId, out.zones.map(z => z.zone), out.zones.map(z => z.path), out.zones.map(z => z.purl),
        out.zones.map(z => z.signal), out.zones.map(z => z.source)])
  }
  if (out.findings.length) {
    await db.query(
      `INSERT INTO finding_criticality (finding_id, scan_id, score, zones)
       SELECT u.id, $1, u.score, string_to_array(u.zones, ',')::text[]
         FROM unnest($2::uuid[], $3::smallint[], $4::text[]) AS u (id, score, zones)`,
      [input.scanId, out.findings.map(x => x.finding_id), out.findings.map(x => x.score), out.findings.map(x => x.zones.join(','))])
  }
}
