// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Couverture d'analyse (G15) : ce qui n'a pas été analysé. Les entrées vont
// dans scans.coverage.gaps, à côté de celles de la file d'analyses (C, par
// exemple une catégorie du profil sans module) ; chaque producteur ne remplace
// que ses propres types d'entrée. Le quality gate (E) en fait une raison non
// bloquante en 0.3.

import { join } from 'node:path'
import type { Queryable } from '../utils/db'
import { DECLARED_LANGUAGES, MEASURED_MODULES, coveringTool, readMeasured, type CodeTool, type MeasuredCoverage } from '#shared/code-coverage'
import { readModuleHints } from './manifest'
import { readBoundedText } from './fsread'

export type CoverageGap
  = | { kind: 'skipped-files', count: number, reasons: Record<string, number>, sample: string[] }
    // 1.0.8 : nombre de fichiers détectés et modules du catalogue qui couvriraient le langage.
    | { kind: 'language-without-module', language: string, files?: number, modules?: string[] }
    | { kind: 'lockfile-missing', manifest: string, manager: string | null }
    | { kind: 'output-truncated', module: string }
    // 1.1.12 : raison précise (outputErrorReason, ingest.ts), en anglais comme les codes.
    | { kind: 'output-error', module: string, code: string, reason?: string, output?: string, detail?: string, sample?: string }
    // 0.6 (chantier D) : module sans fichier concerné (V6, contrat 23) ; SBOM attendu, dépôt lu (V3).
    | { kind: 'not-applicable', code: 'not-applicable', module: string, reason: 'no-matching-files' }
    | { kind: 'sbom-fallback', module: string }
    // 1.1.29 : dépendances transitives non résolues (service injoignable ou en échec) : déclarées seulement.
    | { kind: 'transitive-unresolved', module: string, reason: 'offline' | 'failed' }
    // 1.6.1 (Q1) : suivi de la donnée entre fichiers arrêté au délai (règles) ou en échec ; entre fonctions, il est complet.
    | { kind: 'interfile-partial', module: string, reason: 'partial' | 'failed', rules: string[] }
    // 1.6.6 (Q2) : défauts témoins posés dans une copie du projet et que les règles n'ont pas vus.
    | { kind: 'witness-missed', module: string, language: string, path: string, cwes: string[], count: number, total: number }
    // 0.7 (§ 3.5) : module d'analyse par IA en échec (relais, modèle, sortie) : hors verdict, mais signalé (G15).
    | { kind: 'ai-module-failed', module: string, code: string }
    // 1.3.2 (W20) : composants du SBOM qu'aucune source de veille ne couvre (par type de purl).
    | { kind: 'watch-uncovered', count: number, types: Record<string, number>, sample: string[] }
    // 1.3.5 (W11) : alertes ouvertes de la forge (Dependabot, GitLab) qu'aucun résultat de l'analyse ne cite.
    | { kind: 'forge-only', count: number, source: 'dependabot' | 'gitlab', sample: string[] }

export function scansDir(): string {
  return process.env.SCANORIA_SCANS_DIR || '/var/lib/scanoria/scans'
}

const JOB_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/** Fichiers ignorés par le runner (result.json, source.skipped), lecture tolérante. */
export async function skippedFromResult(jobId: string | null): Promise<CoverageGap | null> {
  if (!jobId || !JOB_RE.test(jobId)) return null
  const file = join(scansDir(), 'results', jobId, 'result.json')
  try {
    const text = await readBoundedText(file, 8 * 1024 * 1024)
    if (text === null) return null
    const doc = JSON.parse(text) as { source?: { skipped?: unknown } }
    const skipped = Array.isArray(doc.source?.skipped) ? doc.source.skipped : []
    if (!skipped.length) return null
    const reasons: Record<string, number> = {}
    const sample: string[] = []
    for (const s of skipped.slice(0, 1000)) {
      if (!s || typeof s !== 'object') continue
      const { path, reason } = s as { path?: unknown, reason?: unknown }
      const r = typeof reason === 'string' && /^[a-z-]{1,32}$/.test(reason) ? reason : 'other'
      reasons[r] = (reasons[r] ?? 0) + 1
      if (typeof path === 'string' && sample.length < 20) sample.push(path.slice(0, 1024))
    }
    return { kind: 'skipped-files', count: skipped.length, reasons, sample }
  }
  catch {
    return null
  }
}

interface Detection {
  languages?: unknown
  language_files?: unknown
  package_managers?: unknown
  missing_lockfiles?: unknown
}

/** Modules du catalogue qui ont des règles pour un langage (1.0.8, affichés avec le trou). */
export function languageModules(language: string): string[] {
  return Object.keys(DECLARED_LANGUAGES).filter(id => DECLARED_LANGUAGES[id]!.includes(language))
}

/** Langages détectés dans le dépôt, avec leur nombre de fichiers quand il est connu. */
export function detectedLanguages(detection: Detection | null): { language: string, files?: number }[] {
  if (!detection || typeof detection !== 'object') return []
  const counts = detection.language_files && typeof detection.language_files === 'object' ? detection.language_files as Record<string, unknown> : {}
  const out: { language: string, files?: number }[] = []
  for (const l of (Array.isArray(detection.languages) ? detection.languages : []).slice(0, 50)) {
    const name = typeof l === 'string' ? l : l && typeof l === 'object' && typeof (l as { name?: unknown }).name === 'string' ? (l as { name: string }).name : null
    if (!name || !/^[a-z0-9+#.-]{1,32}$/i.test(name)) continue
    const language = name.toLowerCase()
    const files = counts[name] ?? counts[language]
    out.push({ language, ...(typeof files === 'number' && Number.isInteger(files) && files >= 0 ? { files } : {}) })
  }
  return out
}

/**
 * Outils de l'analyse et langages pour lesquels ils ont des règles (1.6.6, Q2) : mesuré par
 * l'enveloppe d'Opengrep et de Semgrep, sinon déclaré (shared/code-coverage.ts, applies_to d'un
 * module privé). Un module d'IA ou qui lit autre chose que du code ne couvre aucun langage.
 */
export async function codeTools(db: Queryable, scanId: string): Promise<CodeTool[]> {
  // 1.0.8 : un module encore en attente ou en cours compte comme couvrant (V8 calcule la
  // couverture avant la fin) ; la passe finale, où plus rien n'est en cours, tranche.
  const mods = await db.query<{ module_id: string, module_version: string, status: string, code: unknown }>(
    `SELECT m.module_id, m.module_version, m.status, s.coverage->'code' AS code
       FROM scan_modules m JOIN scans s ON s.id = m.scan_id
      WHERE m.scan_id = $1 AND m.status IN ('ok', 'pending', 'running') ORDER BY m.module_id`,
    [scanId],
  )
  const tools: CodeTool[] = []
  for (const m of mods.rows) {
    const measured = readMeasured(m.code, m.module_id)
    if (measured) {
      tools.push({ id: m.module_id, languages: Object.keys(measured.languages), measured })
      continue
    }
    if (MEASURED_MODULES.includes(m.module_id) && m.status !== 'ok') {
      tools.push({ id: m.module_id, languages: 'any' })
      continue
    }
    const hints = await readModuleHints(m.module_id, m.module_version)
    const languages = DECLARED_LANGUAGES[m.module_id] ?? (hints.isPrivate ? hints.codeLanguages ?? [] : hints.categories.includes('iac') && !hints.aiRelay ? ['hcl'] : [])
    if (languages.length) tools.push({ id: m.module_id, languages: [...languages] })
  }
  return tools
}

/** Remplace ce que l'enveloppe d'un module a mesuré ; null : rien de mesuré, l'ancien état part. */
export async function storeMeasuredCoverage(db: Queryable, scanId: string, moduleId: string, measured: MeasuredCoverage | null): Promise<void> {
  if (!measured) {
    await db.query(`UPDATE scans SET coverage = coverage #- ARRAY['code', $2::text] WHERE id = $1 AND coverage->'code' ? $2::text`, [scanId, moduleId])
    return
  }
  await db.query(
    `UPDATE scans SET coverage = COALESCE(coverage, '{}'::jsonb)
       || jsonb_build_object('code', COALESCE(coverage->'code', '{}'::jsonb) || jsonb_build_object($2::text, $3::jsonb)) WHERE id = $1`,
    [scanId, moduleId, JSON.stringify(measured)],
  )
}

export function witnessGaps(moduleId: string, measured: MeasuredCoverage): CoverageGap[] {
  return Object.entries(measured.languages).flatMap(([language, { witness }]) => {
    if (!witness) return []
    const cwes = Object.keys(witness.found).filter(c => !witness.found[c])
    return cwes.length ? [{ kind: 'witness-missed' as const, module: moduleId, language, path: witness.dir, cwes, count: cwes.length, total: Object.keys(witness.found).length }] : []
  })
}

export function gapsFromDetection(detection: Detection | null, tools: CodeTool[]): CoverageGap[] {
  if (!detection || typeof detection !== 'object') return []
  const gaps: CoverageGap[] = []
  for (const l of detectedLanguages(detection)) {
    if (tools.some(tool => coveringTool(tool, l.language))) continue
    gaps.push({ kind: 'language-without-module', ...l, modules: languageModules(l.language) })
  }
  const seen = new Set<string>()
  const managers = Array.isArray(detection.package_managers) ? detection.package_managers : []
  for (const m of managers.slice(0, 100)) {
    if (!m || typeof m !== 'object') continue
    const { name, manifest, lockfile } = m as { name?: unknown, manifest?: unknown, lockfile?: unknown }
    if (lockfile !== null || typeof manifest !== 'string') continue
    seen.add(manifest)
    gaps.push({ kind: 'lockfile-missing', manifest: manifest.slice(0, 1024), manager: typeof name === 'string' ? name.slice(0, 32) : null })
  }
  const missing = Array.isArray(detection.missing_lockfiles) ? detection.missing_lockfiles : []
  for (const p of missing.slice(0, 100)) {
    if (typeof p === 'string' && !seen.has(p)) {
      seen.add(p)
      gaps.push({ kind: 'lockfile-missing', manifest: p.slice(0, 1024), manager: null })
    }
  }
  return gaps
}

export async function computeCoverage(db: Queryable, scanId: string): Promise<CoverageGap[]> {
  const r = await db.query<{ job_id: string | null, detection: Detection | null }>(
    'SELECT s.job_id::text, p.detection FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = $1',
    [scanId],
  )
  const row = r.rows[0]
  if (!row) return []
  const gaps: CoverageGap[] = []
  const skipped = await skippedFromResult(row.job_id)
  if (skipped) gaps.push(skipped)
  gaps.push(...gapsFromDetection(row.detection, await codeTools(db, scanId)))
  return gaps
}

/**
 * Remplace dans scans.coverage.gaps les entrées des types donnés (pour un
 * module donné si précisé) par les nouvelles ; les autres entrées et les
 * autres clés de coverage restent intactes.
 */
export async function mergeCoverageGaps(db: Queryable, scanId: string, gaps: CoverageGap[], kinds: CoverageGap['kind'][], moduleId?: string): Promise<void> {
  const r = await db.query<{ coverage: Record<string, unknown> | null }>('SELECT coverage FROM scans WHERE id = $1 FOR UPDATE', [scanId])
  const coverage = r.rows[0]?.coverage && typeof r.rows[0].coverage === 'object' ? { ...r.rows[0].coverage } : {}
  const current = Array.isArray(coverage.gaps) ? coverage.gaps as Record<string, unknown>[] : []
  const kept = current.filter(g => !(g && kinds.includes(g.kind as CoverageGap['kind']) && (moduleId === undefined || g.module === moduleId)))
  coverage.gaps = [...kept, ...gaps]
  await db.query('UPDATE scans SET coverage = $2 WHERE id = $1', [scanId, JSON.stringify(coverage)])
}
