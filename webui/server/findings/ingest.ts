// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 5 de la 0.3 (chantiers-0.3/README.md), appelé par la file
// d'analyses (C) :
// - ingestModuleOutputs : sorties SARIF / CycloneDX d'un module « ok » →
//   findings dédupliqués par empreinte stable (G19), gravités normalisées
//   (G5), secrets masqués (F7), avis MAL- marqués (H4) ;
// - finalizeScanFindings : nouveau code (scan_findings.is_new), résultats
//   corrigés ou réapparus, couverture d'analyse (G15).

import { lstat, readFile, realpath } from 'node:fs/promises'
import { join, sep } from 'node:path'
import type pg from 'pg'
import { CATEGORIES, SEVERITY_RANK } from '#shared/analysis'
import { enqueueFindingTasks } from '../ai/hooks'
import type { Queryable } from '../utils/db'
import { readModuleHints } from './manifest'
import { normalizePath } from './normalize'
import { parseCycloneDx, parseSarif, type ParsedFinding, type ParseIssue, type ParseOutput } from './parse'
import { resolveSeverities } from './severity'
import { isTestPath } from '#shared/test-paths'
import { outputErrorReason as sharedReason } from '#shared/output-error'
import { computeCoverage, mergeCoverageGaps, storeMeasuredCoverage, witnessGaps, type CoverageGap } from './coverage'
import { assignCorrelationKeys } from './correlation'
import { assignOwners, readCodeowners } from './owners'
import { applyTriageRulesOnIngest, closedByRules } from './triage-rules'
import { closeStaleFindings } from './stale-findings'
import { recordEolFindings } from './eol'
import { recordOutdatedFindings } from './outdated'
import { recordNvdFindings } from './nvd'
import { recordAccess, recordFacts } from '../online/access'
import { INVENTORY_MODULE, inventoryFromSarif, storeAgentInventory } from '../ai/agent-inventory'

export const MAX_OUTPUT_BYTES = 64 * 1024 * 1024
const OUTPUT_PATH_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/
const BATCH = 500
/** Erreurs qui rendent la sortie d'un module inexploitable (rien ne peut passer « corrigé »). */
const UNREADABLE = new Set<string>(['output-unreadable', 'output-too-large', 'output-path', 'invalid-json', 'invalid-document', 'tool-error', 'target-blocked', 'target-degraded', 'target-unreachable', 'target-login-failed'])

export interface IngestInput {
  scanId: string
  moduleId: string
  /** results/<job-id>/ du runner. */
  resultDir: string
  /** Chemins relatifs à resultDir (scan-result.schema.json, modules[].outputs). */
  outputs: { sarif?: string | null, cyclonedx?: string | null }
  /** J6 (0.6) : catégories d'un outil externe, qui n'a pas de manifeste. */
  categories?: string[]
  /** J6 (0.6) : document produit hors de l'appliance (masquage agressif, ParseContext.external). */
  external?: boolean
  /** 0.7 (contrat 32) : le runner a lancé le module par le relais IA (result.json, ai_relay). */
  aiRelay?: boolean
}

export interface IngestError {
  code: 'output-unreadable' | 'output-too-large' | 'output-path' | 'invalid-json' | ParseIssue['code']
  output?: 'sarif' | 'cyclonedx'
  detail?: string
  /** 1.1.12 : élément en cause, nettoyé et masqué (ParseIssue.sample). */
  sample?: string
}

/** 1.1.12 : raison précise d'une sortie rejetée (#shared/output-error), en anglais pour les journaux. */
export function outputErrorReason(e: Pick<IngestError, 'code' | 'output' | 'detail' | 'sample'>): string {
  return sharedReason(e)
}

export interface IngestOutcome {
  /** Résultats enregistrés pour ce module dans cette analyse. */
  count: number
  /** Résultats jamais vus auparavant dans le projet. */
  newCount: number
  errors: IngestError[]
}

type Db = pg.Pool | Queryable

async function inTransaction<T>(db: Db, fn: (q: Queryable) => Promise<T>): Promise<T> {
  if ('connect' in db && typeof db.connect === 'function') {
    const client = await (db as pg.Pool).connect()
    try {
      await client.query('BEGIN')
      const out = await fn(client)
      await client.query('COMMIT')
      return out
    }
    catch (err) {
      await client.query('ROLLBACK').catch(() => {})
      throw err
    }
    finally {
      client.release()
    }
  }
  return fn(db) // l'appelant tient déjà une transaction
}

/** Lit une sortie sans suivre de lien, sans sortir de resultDir, taille bornée. */
export async function readOutput(resultDir: string, rel: string): Promise<{ doc?: unknown, error?: IngestError }> {
  if (!OUTPUT_PATH_RE.test(rel) || rel.split('/').some(s => s === '.' || s === '..')) return { error: { code: 'output-path' } }
  let root: string
  try {
    root = await realpath(resultDir)
  }
  catch {
    return { error: { code: 'output-unreadable' } }
  }
  const full = join(root, rel)
  try {
    // Aucun composant du chemin ne doit être un lien symbolique.
    let cur = root
    for (const seg of rel.split('/')) {
      cur = join(cur, seg)
      if ((await lstat(cur)).isSymbolicLink()) return { error: { code: 'output-path' } }
    }
    const st = await lstat(full)
    if (!st.isFile() || st.nlink > 1) return { error: { code: 'output-unreadable' } }
    if (st.size > MAX_OUTPUT_BYTES) return { error: { code: 'output-too-large', detail: `${st.size}` } }
    const real = await realpath(full)
    if (!real.startsWith(root + sep)) return { error: { code: 'output-path' } }
    const raw = await readFile(real, 'utf8')
    try {
      return { doc: JSON.parse(raw) }
    }
    catch {
      return { error: { code: 'invalid-json' } }
    }
  }
  catch {
    return { error: { code: 'output-unreadable' } }
  }
}

interface ScanRow {
  id: string
  project_id: string
  ref: string
  commit_sha: string | null
  /** Re-corrélation (F3) : analyse d'origine du SBOM relu. */
  sbom_source: string | null
  /** 1.4.9 : analyse du code fusionné (branche par défaut, ou archive), seule à lire les annotations du code. */
  merged_code: boolean
}

async function loadScan(db: Queryable, scanId: string): Promise<ScanRow> {
  const r = await db.query<ScanRow>(`SELECT id, project_id, ref, commit_sha, CASE WHEN trigger = 'recorrelate' THEN sbom_source::text END AS sbom_source,
              pull_request IS NULL AND trigger IN ('manual', 'schedule', 'commit', 'webhook', 'api')
                AND (ref = 'archive' OR EXISTS (SELECT 1 FROM projects p
                       WHERE p.id = scans.project_id AND scans.ref IN (p.default_branch, 'refs/heads/' || p.default_branch))) AS merged_code
       FROM scans WHERE id = $1`, [scanId])
  const scan = r.rows[0]
  if (!scan) throw new Error(`scan not found: ${scanId}`)
  return scan
}

async function moduleVersion(db: Queryable, scanId: string, moduleId: string): Promise<string | null> {
  const r = await db.query<{ module_version: string }>('SELECT module_version FROM scan_modules WHERE scan_id = $1 AND module_id = $2', [scanId, moduleId])
  return r.rows[0]?.module_version ?? null
}

interface UpsertRow {
  id: string
  inserted: boolean
  severity: string
  tool: string
  rule_id: string
  category: string
  secret_type: string | null
}

/**
 * Contrat 32 : un résultat IA non confirmé est de niveau informatif (`info`) ;
 * sa gravité native reste dans native_severity, et la gravité normalisée lui
 * est rendue à la confirmation (confirmAiFinding), puis à chaque ingestion.
 */
async function informationalUntilConfirmed<F extends { fingerprint: string, severity: string }>(db: Queryable, projectId: string, findings: F[]): Promise<F[]> {
  if (!findings.length) return findings
  const { rows } = await db.query<{ fingerprint: string }>(
    `SELECT fingerprint FROM findings
      WHERE project_id = $1 AND fingerprint = ANY($2::text[]) AND origin = 'ai' AND ai_confirmed_at IS NOT NULL`,
    [projectId, findings.map(f => f.fingerprint)],
  )
  const confirmed = new Set(rows.map(r => r.fingerprint))
  return findings.map(f => (confirmed.has(f.fingerprint) ? f : { ...f, severity: 'info' }))
}

/**
 * G19 : un résultat dont l'empreinte a changé avec la lecture (paquet de Grype,
 * 1.1.5) reprend sa ligne, donc son statut de tri, ses exceptions et son
 * historique, tant que la nouvelle empreinte n'existe pas déjà.
 */
export async function rekeyLegacy(db: Queryable, projectId: string, findings: Pick<ParsedFinding, 'fingerprint' | 'legacyFingerprint'>[]): Promise<number> {
  const pairs = findings.filter(f => f.legacyFingerprint && f.legacyFingerprint !== f.fingerprint)
    .map(f => ({ old: f.legacyFingerprint!, new: f.fingerprint }))
  if (!pairs.length) return 0
  const r = await db.query(
    `UPDATE findings f SET fingerprint = x.new, updated_at = now()
       FROM (SELECT DISTINCT ON (old) old, new FROM jsonb_to_recordset($2::jsonb) AS y(old text, new text) ORDER BY old, new) x
      WHERE f.project_id = $1 AND f.fingerprint = x.old
        AND NOT EXISTS (SELECT 1 FROM findings n WHERE n.project_id = $1 AND n.fingerprint = x.new)`,
    [projectId, JSON.stringify(pairs)])
  return r.rowCount ?? 0
}

async function upsert(db: Queryable, scan: ScanRow, findings: (ParsedFinding & { severity: string })[], origin: 'module' | 'ai' = 'module'): Promise<UpsertRow[]> {
  const out: UpsertRow[] = []
  await rekeyLegacy(db, scan.project_id, findings)
  for (let i = 0; i < findings.length; i += BATCH) {
    const batch = findings.slice(i, i + BATCH).map(f => ({
      fingerprint: f.fingerprint,
      tool: f.tool,
      rule_id: f.ruleId,
      category: f.category,
      severity: f.severity,
      native_severity: f.nativeSeverity,
      title: f.title,
      message: f.message,
      path: f.path,
      start_line: f.startLine,
      end_line: f.endLine,
      snippet: f.snippet,
      cwe: f.cwe,
      vuln_ids: f.vulnIds,
      package: f.package,
      malicious: f.malicious,
      secret_type: f.secretType,
      historical: f.historical ?? false,
      suppressed: f.suppressed ?? false,
      not_applicable: f.notApplicable ?? null,
      origin_commit: f.originCommit ?? null,
      data_flow: f.dataFlow ?? null,
      endpoint: f.endpoint ?? null,
    }))
    // Réapparition : « corrigé » ou acceptation échue redevient « nouveau » (§ 12.6) ;
    // faux positif et acceptation en cours sont conservés.
    const res = await db.query<UpsertRow>(
      `INSERT INTO findings AS f (project_id, fingerprint, tool, rule_id, category, severity, native_severity,
              title, message, path, start_line, end_line, snippet, cwe, vuln_ids, package, malicious,
              secret_type, secret_state, first_scan_id, first_commit, last_scan_id, last_commit, origin, historical, origin_commit, suppressed, not_applicable, data_flow, endpoint)
       SELECT $1, x.fingerprint, x.tool, x.rule_id, x.category, x.severity, x.native_severity,
              x.title, x.message, x.path, x.start_line, x.end_line, x.snippet, x.cwe, x.vuln_ids, x.package, x.malicious,
              x.secret_type, CASE WHEN x.secret_type IS NOT NULL THEN 'to-revoke' END, $2, $3, $2, $3, $5, x.historical, x.origin_commit, $6 AND x.suppressed,
              CASE WHEN $6 THEN x.not_applicable END, NULLIF(x.data_flow, 'null'::jsonb), NULLIF(x.endpoint, 'null'::jsonb)
         FROM jsonb_to_recordset($4::jsonb) AS x(fingerprint text, tool text, rule_id text, category text, severity text,
              native_severity text, title text, message text, path text, start_line integer, end_line integer, snippet text,
              cwe text[], vuln_ids text[], package jsonb, malicious boolean, secret_type text,
              historical boolean, origin_commit text, suppressed boolean, not_applicable text, data_flow jsonb, endpoint jsonb)
       ON CONFLICT (project_id, fingerprint) DO UPDATE SET
              tool = EXCLUDED.tool, rule_id = EXCLUDED.rule_id, category = EXCLUDED.category,
              severity = EXCLUDED.severity, native_severity = EXCLUDED.native_severity,
              title = EXCLUDED.title, message = EXCLUDED.message, path = EXCLUDED.path,
              start_line = EXCLUDED.start_line, end_line = EXCLUDED.end_line, snippet = EXCLUDED.snippet,
              cwe = EXCLUDED.cwe, vuln_ids = EXCLUDED.vuln_ids, package = EXCLUDED.package,
              malicious = f.malicious OR EXCLUDED.malicious,
              -- 1.1.11 : un résultat reclassé hors des secrets (heuristique d'un analyseur
              -- de code) perd son type et son suivi F7 ; un secret garde les siens.
              secret_type = CASE WHEN EXCLUDED.category = 'secrets' THEN COALESCE(f.secret_type, EXCLUDED.secret_type) END,
              secret_state = CASE WHEN EXCLUDED.category = 'secrets' THEN COALESCE(f.secret_state, EXCLUDED.secret_state) END,
              -- 1.6.1 : une PR n'analyse que les fichiers modifiés ; elle n'efface pas un chemin connu.
              data_flow = CASE WHEN $6 THEN EXCLUDED.data_flow ELSE COALESCE(EXCLUDED.data_flow, f.data_flow) END, endpoint = EXCLUDED.endpoint, historical = EXCLUDED.historical, origin_commit = COALESCE(EXCLUDED.origin_commit, f.origin_commit),
              -- 1.4.9 : une PR ou une autre branche ne change jamais l'annotation lue sur la branche par défaut.
              suppressed = CASE WHEN $6 THEN EXCLUDED.suppressed ELSE f.suppressed END,
              not_applicable = CASE WHEN $6 THEN EXCLUDED.not_applicable ELSE f.not_applicable END,
              status = CASE WHEN f.status = 'fixed' OR (f.status = 'accepted' AND f.status_until < current_date)
                            THEN 'new' ELSE f.status END,
              status_until = CASE WHEN f.status = 'fixed' OR (f.status = 'accepted' AND f.status_until < current_date)
                                  THEN NULL ELSE f.status_until END,
              status_by = CASE WHEN f.status = 'fixed' OR (f.status = 'accepted' AND f.status_until < current_date)
                               THEN NULL ELSE f.status_by END,
              status_at = CASE WHEN f.status = 'fixed' OR (f.status = 'accepted' AND f.status_until < current_date)
                               THEN now() ELSE f.status_at END,
              last_scan_id = EXCLUDED.last_scan_id, last_commit = EXCLUDED.last_commit, updated_at = now(),
              -- 0.7 (contrat 32) : un résultat repris par un module d'IA devient « IA » (jamais l'inverse).
              origin = CASE WHEN EXCLUDED.origin = 'ai' AND f.origin = 'module' THEN 'ai' ELSE f.origin END
       RETURNING id, (xmax = 0) AS inserted, severity, tool, rule_id, category, secret_type`,
      [scan.project_id, scan.id, scan.commit_sha, JSON.stringify(batch), origin, scan.merged_code],
    )
    out.push(...res.rows)
    await db.query(
      `INSERT INTO scan_findings (scan_id, finding_id, is_new)
       SELECT $1, unnest($2::uuid[]), false
       ON CONFLICT (scan_id, finding_id) DO NOTHING`,
      [scan.id, res.rows.map(r => r.id)],
    )
  }
  return out
}

/**
 * Résultat de dépendance sans fichier d'origine : la re-corrélation (F3) relit un
 * SBOM qui n'a que des purl, et Dependency-Track ne connaît que des composants. Il
 * reprend le fichier de verrouillage du composant (sbom_components.paths de
 * l'analyse d'origine, ou de l'analyse en cours), pour que les règles de tri par
 * chemin (F4) s'y appliquent. Un composant présent à plusieurs endroits prend le
 * chemin qu'aucune règle n'écarte, hors tests d'abord : une règle sur un banc
 * d'essai ne ferme jamais la même dépendance livrée ailleurs.
 * 1.6.23 : pendant une re-corrélation, le chemin écrit par l'outil n'est jamais un
 * fichier du dépôt (OSV-Scanner : « sbom.cdx.json », Trivy : « Node.js » ou vide) :
 * il est toujours remplacé, ou retiré si le composant n'a pas de fichier connu.
 * L'empreinte d'une dépendance ne dépend pas du chemin (G19) : elle est inchangée.
 */
export async function withSbomPaths<T extends ParsedFinding & { severity: string }>(db: Queryable, scan: Pick<ScanRow, 'id' | 'project_id' | 'sbom_source'>, findings: T[]): Promise<T[]> {
  const unlocated = (f: T) => !!f.package && (!f.path || !!scan.sbom_source)
  const names = [...new Set(findings.filter(unlocated).map(f => f.package!.name))]
  if (!names.length) return findings
  const withoutFile = (f: T) => (f.path ? { ...f, path: null } : f)
  const r = await db.query<{ ecosystem: string, name: string, version: string | null, paths: string[] }>(
    `SELECT ecosystem, name, version, paths FROM sbom_components
      WHERE scan_id = $1 AND project_id = $2 AND name = ANY($3::text[]) AND cardinality(paths) > 0
      ORDER BY name, version, ecosystem, purl`, [scan.sbom_source ?? scan.id, scan.project_id, names])
  const byPkg = new Map<string, { ecosystem: string, paths: string[] }[]>()
  for (const c of r.rows) {
    const paths = c.paths.map(p => normalizePath(p)).filter((p): p is string => !!p && p !== '/')
    if (!paths.length) continue
    const key = `${c.name}\u001f${c.version ?? ''}`
    byPkg.set(key, [...(byPkg.get(key) ?? []), { ecosystem: c.ecosystem, paths }])
  }
  if (!byPkg.size) return findings.map(f => (unlocated(f) ? withoutFile(f) : f))
  const closed = await closedByRules(db, scan.project_id)
  return findings.map((f) => {
    if (!unlocated(f)) return f
    const eco = f.package!.ecosystem?.toLowerCase()
    const paths = (byPkg.get(`${f.package!.name}\u001f${f.package!.version ?? ''}`) ?? [])
      .filter(c => !eco || c.ecosystem.toLowerCase() === eco)
      .flatMap(c => c.paths)
    if (!paths.length) return withoutFile(f)
    const rank = (path: string) => (closed({ path, tool: f.tool, rule_id: f.ruleId, severity: f.severity }) ? 2 : 0) + (isTestPath(path) ? 1 : 0)
    const best = paths.reduce((a, b) => (rank(b) < rank(a) ? b : a), paths[0]!)
    return { ...f, path: best.slice(0, 1024) }
  })
}

/** Contrat 5 : sorties d'un module « ok » → résultats unifiés. */
export async function ingestModuleOutputs(db: Db, input: IngestInput): Promise<IngestOutcome> {
  const errors: IngestError[] = []
  const scan = await loadScan(db, input.scanId)
  const hints = await readModuleHints(input.moduleId, await moduleVersion(db, input.scanId, input.moduleId))
  const ctx = { moduleId: input.moduleId, moduleCategories: (input.categories ?? hints.categories).filter(c => (CATEGORIES as readonly string[]).includes(c)), external: input.external }

  const parsed: ParsedFinding[] = []
  let interfile: ParseOutput['interfile']
  let measured: ParseOutput['codeCoverage']
  for (const kind of ['sarif', 'cyclonedx'] as const) {
    const rel = input.outputs[kind]
    if (!rel) continue
    const { doc, error } = await readOutput(input.resultDir, rel)
    if (error) {
      errors.push({ ...error, output: kind })
      continue
    }
    // K7 (0.7) : inventaire des workflows d'agents porté par le SARIF d'agentic-radar.
    if (kind === 'sarif' && input.moduleId === INVENTORY_MODULE && !input.external) {
      const inv = inventoryFromSarif(doc)
      if (inv) await storeAgentInventory(db, scan, (await moduleVersion(db, input.scanId, input.moduleId)) ?? '?', inv)
    }
    const out = kind === 'sarif' ? parseSarif(doc, ctx) : parseCycloneDx(doc, ctx)
    for (const issue of out.issues) errors.push({ ...issue, output: kind })
    parsed.push(...out.findings)
    interfile = out.interfile ?? interfile
    // 1.6.0 (T1) : accès à l'application testée, gardé même quand le test n'a pas pu avoir lieu.
    if (out.access) await recordAccess(db, scan.id, input.moduleId, out.access)
    measured = out.codeCoverage ?? measured
    for (const f of out.facts ?? []) await recordFacts(db, scan.id, input.moduleId, f.kind, f.data)
  }
  // Deux sorties du même module peuvent décrire le même résultat : une seule ligne.
  const unique = [...new Map(parsed.map(f => [f.fingerprint, f])).values()]

  const rows = await inTransaction(db, async (q) => {
    const severities = await resolveSeverities(q, input.moduleId, unique.map(f => f.nativeSeverity), hints.severityMap)
    // 0.7 (contrat 32) : résultats d'un module relié au relais IA (d'après le runner,
    // ou le manifeste du catalogue), hors verdict jusqu'à confirmation.
    const origin = (input.aiRelay || hints.aiRelay) && !input.external ? 'ai' : 'module'
    let withSeverity = unique.map((f) => {
      const sev = severities.get(f.nativeSeverity) ?? 'medium'
      // 1.1.25 : plafond d'un secret deviné par un analyseur de code (parse.ts).
      return { ...f, severity: f.severityCap && ((SEVERITY_RANK as Record<string, number>)[sev] ?? 0) > SEVERITY_RANK[f.severityCap] ? f.severityCap : sev }
    })
    if (origin === 'ai') withSeverity = await informationalUntilConfirmed(q, scan.project_id, withSeverity)
    const res = await upsert(q, scan, await withSbomPaths(q, scan, withSeverity), origin)
    // F16 (0.5, contrat 18) : clé de recoupement entre outils, sans toucher à l'empreinte G19.
    await assignCorrelationKeys(q, res.map(r => r.id))
    // 0.7 (B) : responsables lus dans CODEOWNERS (F6), puis règles de tri en masse (F4).
    if (!input.external) await assignOwners(q, scan.project_id, res.map(r => r.id), await readCodeowners(input.resultDir))
    await applyTriageRulesOnIngest(q, scan.project_id, res.map(r => r.id))
    // G15 : sortie tronquée ou illisible consignée dans la couverture. Une sortie
    // illisible empêche aussi de déclarer « corrigés » les résultats de ce module.
    const gaps: CoverageGap[] = []
    if (errors.some(e => e.code === 'truncated')) gaps.push({ kind: 'output-truncated', module: input.moduleId })
    // 1.6.1 (Q1) : la passe principale est complète ; seul le suivi entre fichiers ne l'est pas.
    if (interfile) gaps.push({ kind: 'interfile-partial', module: input.moduleId, reason: interfile.state, rules: interfile.rules })
    if (!input.external) await storeMeasuredCoverage(q, scan.id, input.moduleId, measured ?? null)
    if (measured) gaps.push(...witnessGaps(input.moduleId, measured))
    // 1.1.12 : toute erreur qui rend le module non concluant (worker.ts) est
    // consignée avec sa raison, plus seulement les sorties illisibles.
    const unreadable = errors.find(e => UNREADABLE.has(e.code)) ?? errors.find(e => e.code !== 'truncated')
    if (unreadable) {
      gaps.push({
        kind: 'output-error', module: input.moduleId, code: unreadable.code, reason: outputErrorReason(unreadable),
        // Faits de la raison, traduits au rendu (page, rapport).
        ...(unreadable.output ? { output: unreadable.output } : {}),
        ...(unreadable.detail ? { detail: unreadable.detail.slice(0, 64) } : {}),
        ...(unreadable.sample ? { sample: unreadable.sample } : {}),
      })
    }
    await mergeCoverageGaps(q, scan.id, gaps, ['output-truncated', 'output-error', 'interfile-partial', 'witness-missed'], input.moduleId)
    return res
  })

  // Précalculs IA (contrat 7) : I2 explication, I3 pré-tri, I14 typage des secrets, I17 traduction.
  await enqueueFindingTasks(db, scan.project_id, rows, await moduleVersion(db, input.scanId, input.moduleId))
  return { count: rows.length, newCount: rows.filter(r => r.inserted).length, errors }
}

/**
 * 1.3.0 (W8) : résultats calculés par la console elle-même (outil synthétique
 * comme « scanoria-eol »), gravité déjà normalisée. Même enregistrement qu'un
 * module (empreinte, recoupement F16, règles de tri F4), dans la transaction de
 * l'appelant ; l'appelant inscrit le module synthétique dans scan_modules.
 */
export async function ingestSyntheticFindings(q: Queryable, scanId: string, findings: (ParsedFinding & { severity: string })[]): Promise<{ count: number, newCount: number }> {
  if (!findings.length) return { count: 0, newCount: 0 }
  const scan = await loadScan(q, scanId)
  const unique = [...new Map(findings.map(f => [f.fingerprint, f])).values()]
  const res = await upsert(q, scan, unique, 'module')
  await assignCorrelationKeys(q, res.map(r => r.id))
  await applyTriageRulesOnIngest(q, scan.project_id, res.map(r => r.id))
  return { count: res.length, newCount: res.filter(r => r.inserted).length }
}

export interface FinalizeOutcome {
  total: number
  newCount: number
  fixedCount: number
  coverage: CoverageGap[]
}

/**
 * Contrat 5 : après le dernier module.
 * - is_new : absent de la dernière analyse réussie de la même branche (tout est
 *   nouveau au premier passage) ;
 * - complete : un résultat présent dans l'analyse réussie précédente de la même
 *   branche, d'un module qui a tourné et dont la sortie a été lue, et absent de
 *   celle-ci passe « corrigé » (sans analyse précédente, rien n'est corrigé) ;
 * - résultats périmés fermés : re-corrélation, release, analyse antérieure (1.1.32/1.1.33, closeStaleFindings) ;
 * - couverture (G15) dans scans.coverage.gaps.
 */
export async function finalizeScanFindings(db: Db, scanId: string, opts: { complete: boolean }): Promise<FinalizeOutcome> {
  return inTransaction(db, async (q) => {
    const scan = await loadScan(q, scanId)
    // 1.3.0 (W8) : fins de vie des composants du SBOM, avant le calcul de « nouveau ».
    await recordEolFindings(q, scan.id, ingestSyntheticFindings)
    // 1.3.8 : paquets obsolètes (retard de version, version retirée, dépréciée, dépôt archivé).
    await recordOutdatedFindings(q, scan.id, ingestSyntheticFindings)
    // 1.3.3 (W3, W16) : correspondances CPE du NVD (composants « generic » et produits déclarés).
    await recordNvdFindings(q, scan.id, ingestSyntheticFindings)
    // J6 (0.6) : une analyse externe se compare seulement à la précédente du même
    // outil externe, et une analyse de l'appliance jamais à une analyse externe ;
    // sinon un téléversement rendrait « nouveaux » tous les résultats suivants.
    const prev = await q.query<{ id: string }>(
      `SELECT s.id FROM scans s, (SELECT queued_at, trigger, dast_target_id, dast_mode FROM scans WHERE id = $3) cur
        WHERE s.project_id = $1 AND s.ref = $2 AND s.id <> $3 AND s.status = 'done' AND s.trigger NOT IN ('trial', 'local') AND s.dast_cves IS NULL
          AND s.queued_at <= cur.queued_at
          AND (s.trigger = 'external') = (cur.trigger = 'external')
          -- 1.6.2 : un test d'application se compare au précédent de la même application dans le même
          -- mode, et une analyse du code jamais à lui : sinon, après chaque test hebdomadaire, tous
          -- les résultats du code redevenaient « nouveaux ».
          AND (s.trigger = 'dast') = (cur.trigger = 'dast')
          AND (cur.trigger <> 'dast' OR (s.dast_target_id IS NOT DISTINCT FROM cur.dast_target_id AND s.dast_mode IS NOT DISTINCT FROM cur.dast_mode))
          -- Même outil externe : comparé par module (ext-<nom normalisé>), jamais par le nom brut.
          AND (cur.trigger <> 'external' OR EXISTS (
                SELECT 1 FROM scan_modules a JOIN scan_modules b ON b.module_id = a.module_id
                 WHERE a.scan_id = s.id AND b.scan_id = $3))
        ORDER BY s.finished_at DESC NULLS LAST, s.queued_at DESC LIMIT 1`,
      [scan.project_id, scan.ref, scan.id],
    )
    const prevId = prev.rows[0]?.id ?? null
    await q.query(
      `UPDATE scan_findings sf SET is_new = ($2::uuid IS NULL OR NOT EXISTS (
              SELECT 1 FROM scan_findings p WHERE p.scan_id = $2 AND p.finding_id = sf.finding_id))
        WHERE sf.scan_id = $1`,
      [scan.id, prevId],
    )
    let fixedCount = 0
    // 1.6.17 (T10) : un contrôle ciblé n'a passé que quelques modèles, il ne corrige rien.
    const targeted = (await q.query('SELECT 1 FROM scans WHERE id = $1 AND dast_cves IS NOT NULL', [scan.id])).rowCount
    if (opts.complete && prevId && !targeted) {
      const fixed = await q.query(
        `UPDATE findings f SET status = 'fixed', status_until = NULL, status_by = NULL, status_at = now(), updated_at = now()
          WHERE f.project_id = $1
            AND (f.status IN ('new', 'confirmed') OR (f.status = 'accepted' AND f.status_until < current_date))
            AND f.tool IN (SELECT module_id FROM scan_modules WHERE scan_id = $2 AND status = 'ok')
            AND f.tool NOT IN (SELECT g->>'module' FROM scans s, jsonb_array_elements(
                  CASE WHEN jsonb_typeof(s.coverage->'gaps') = 'array' THEN s.coverage->'gaps' ELSE '[]'::jsonb END) g
                 -- 1.4.9 : une sortie tronquée non plus ne prouve pas l'absence d'un résultat.
                 WHERE s.id = $2 AND g->>'kind' IN ('output-error', 'output-truncated') AND g->>'module' IS NOT NULL)
            -- 1.6.2 : ce qu'une protection ou une page de connexion cache n'est pas corrigé (même règle que online/changes.ts).
            AND NOT EXISTS (SELECT 1 FROM dast_access a WHERE a.scan_id = $2 AND a.module_id = f.tool
                              AND (a.state <> 'reached' OR a.detail->'session'->>'during' = 'false'))
            AND EXISTS (SELECT 1 FROM scan_findings p WHERE p.finding_id = f.id AND (p.scan_id = $3
                  -- 1.6.17 (T10) : ou vu entre-temps par un contrôle ciblé de la même application.
                  OR p.scan_id IN (SELECT c.id FROM scans c JOIN scans cur ON cur.id = $2
                                    WHERE c.dast_cves IS NOT NULL AND c.dast_target_id = cur.dast_target_id AND c.queued_at <= cur.queued_at)))
            AND NOT EXISTS (SELECT 1 FROM scan_findings sf WHERE sf.scan_id = $2 AND sf.finding_id = f.id)
            -- 1.6.17 (T10) : faille exploitée que ce test n'a pas pu revérifier (modèle trop risqué, retiré, application en partie cachée).
            AND NOT EXISTS (SELECT 1 FROM dast_facts df, jsonb_array_elements(df.data->'items') i
                             WHERE df.scan_id = $2 AND df.kind = 'cves' AND i->>'state' <> 'no-match' AND f.category = 'dast'
                               AND (i->>'cve' = ANY (f.vuln_ids) OR substring(f.rule_id FROM 'nuclei/(.*)') IN (SELECT jsonb_array_elements_text(i->'templates'))))
            -- 1.1.26 : une branche ou une PR qui ne voit plus un résultat ne le
            -- corrige pas s'il est encore dans la dernière analyse de la branche
            -- par défaut (la ligne est partagée : il oscillerait corrigé / nouveau).
            -- Sans branche par défaut connue, rien à protéger : comportement d'avant.
            AND NOT EXISTS (
              SELECT 1 FROM projects pr
               CROSS JOIN LATERAL (
                 SELECT d.id FROM scans d
                  WHERE d.project_id = pr.id AND d.id <> $2 AND d.status = 'done' AND d.trigger NOT IN ('trial', 'external', 'local')
                    AND d.ref IN (pr.default_branch, 'refs/heads/' || pr.default_branch)
                    -- dernière analyse de la branche par défaut où l'outil du résultat a tourné
                    AND EXISTS (SELECT 1 FROM scan_modules dm WHERE dm.scan_id = d.id AND dm.module_id = f.tool AND dm.status = 'ok')
                  ORDER BY d.finished_at DESC NULLS LAST, d.queued_at DESC LIMIT 1) ld
               WHERE pr.id = $1 AND $4::text NOT IN (pr.default_branch, 'refs/heads/' || pr.default_branch)
                 AND EXISTS (SELECT 1 FROM scan_findings ds WHERE ds.scan_id = ld.id AND ds.finding_id = f.id))`,
        [scan.project_id, scan.id, prevId, scan.ref],
      )
      fixedCount = fixed.rowCount ?? 0
    }
    // 1.1.32 / 1.1.33 : un résultat que la branche par défaut ne contient plus est fermé,
    // même vu en dernier par une re-corrélation, une release ou une analyse antérieure.
    fixedCount += await closeStaleFindings(q, scan.project_id, opts.complete ? scan.id : null)
    const counts = await q.query<{ total: string, fresh: string }>(
      'SELECT count(*) AS total, count(*) FILTER (WHERE is_new) AS fresh FROM scan_findings WHERE scan_id = $1',
      [scan.id],
    )
    const gaps = await computeCoverage(q, scan.id)
    await mergeCoverageGaps(q, scan.id, gaps, ['skipped-files', 'language-without-module', 'lockfile-missing'])
    return {
      total: Number(counts.rows[0]?.total ?? 0),
      newCount: Number(counts.rows[0]?.fresh ?? 0),
      fixedCount,
      coverage: gaps,
    }
  })
}
