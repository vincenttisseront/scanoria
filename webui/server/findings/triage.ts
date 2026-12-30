// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Consultation et tri des résultats unifiés (§ 6.3) : liste filtrée et
// paginée côté serveur, détail, changement de statut, suivi des secrets (F7).
// Un résultat malveillant (H4) ne peut être ni accepté ni classé faux positif.

import type { Queryable } from '../utils/db'
import { redact } from './redact'
import { exploitPointsSql, INTEL_COLUMNS, intelJoin, threatSql } from '../intel/lookup'
import { groupsFor, type FindingGroup } from './correlation'
import { mineClause } from './owners'
import { compareVersions } from '../sbom/versions'
import { COUNTERS, listReasons, maskReasonSql, noMasked, viewClause, type FindingView, type ListReasons, type MaskedCounts, type MaskReason } from './todo-view'
import { testNoiseSql, testsClause, type TestsFilter } from './test-noise'
import type { DataFlowStep } from './parse'
import type { SecretValidity, ValidityGroup } from '#shared/secret-validity'
import { validityClause } from './secret-validity'
import type { ScopeFilter, ScopeInfo } from '#shared/scope'
import { scopeClause } from './scope'
import type { CallState, VulnerableCall } from '#shared/vulnerable-call'
import { callClause } from './vulnerable-call'
import type { Endpoint, ProofFilter, ProofLevel } from '#shared/proofs'
import { proofClause, proofLevelSql, provenSql } from './proofs'

/** Statut effectif : une acceptation échue redevient « nouveau » d'elle-même. */
export const EFFECTIVE_STATUS = `CASE WHEN f.status = 'accepted' AND f.status_until < current_date THEN 'new' ELSE f.status END`

/** Nouveau : apparu dans la dernière analyse où il a été vu, et pas encore corrigé. */
const IS_NEW = `f.status <> 'fixed' AND EXISTS (SELECT 1 FROM scan_findings n WHERE n.finding_id = f.id AND n.scan_id = f.last_scan_id AND n.is_new)`

export interface FindingFilter {
  project_id?: string
  scan_id?: string
  tool?: string
  severity?: string[]
  category?: string
  status?: string[]
  is_new?: boolean
  secret?: boolean
  malicious?: boolean
  /** 1.6.3 (Q6) : secrets selon leur validité relevée hors ligne. */
  validity?: ValidityGroup
  /** 1.6.4 (Q4) : production, développement, hors image, sans conclusion. */
  scope?: ScopeFilter
  /** 1.6.8 (Q5) : fonction vulnérable appelée, composant importé, jamais importé, sans conclusion. */
  call?: CallState
  /** 1.6.14 (Q10) : constaté aussi sur l'application en ligne. */
  proof?: ProofFilter
  q?: string
  /** H3 (0.5) : EPSS minimal (0 à 1), CVE du catalogue KEV. */
  epss_min?: number
  kev?: boolean
  /** F16 (0.5) : un résultat par problème (groupe de résultats recoupés). */
  grouped?: boolean
  /** 1.4.11 : avec grouped, une ligne par version installée d'un paquet au lieu d'une par vulnérabilité. */
  by_package?: boolean
  /** J6 (0.6) : origine du résultat. */
  origin?: 'module' | 'external' | 'ai'
  /** F6 (0.7) : un responsable lu dans CODEOWNERS. */
  owner?: string
  /** F6 (0.7) : « Mes résultats », compte et ses formes directes (ownerAliases). */
  mine?: { userId: number, aliases: string[] }
  /** 1.1.26 : bruit des tests (analyse de code déclassée par le gate), masqué par défaut. */
  tests?: TestsFilter
  /** 1.4.9 : « todo » (À corriger), une raison de masquage, ou tout (défaut ici ; l'API HTTP choisit, defaultView). */
  view?: FindingView
  limit: number
  offset: number
}

export interface FindingRow {
  id: string
  project_id: string
  project_slug: string
  project_name: string
  fingerprint: string
  tool: string
  rule_id: string
  category: string
  severity: string
  native_severity: string | null
  title: string
  path: string | null
  start_line: number | null
  vuln_ids: string[]
  package: { ecosystem: string | null, name: string, version: string | null, fixed: string[] } | null
  malicious: boolean
  secret_type: string | null
  secret_state: string | null
  /** 1.6.3 (Q6) : état relevé hors ligne ; null sans conclusion. */
  secret_validity?: SecretValidity | null
  /** 1.6.4 (Q4) : portée, null sans conclusion (traité comme livré). */
  scope?: ScopeInfo | null
  /** 1.6.8 (Q5) : fonction vulnérable cherchée dans le code ; null : jamais regardé. */
  vulnerable_call?: VulnerableCall | null
  /** 1.6.14 (Q10) : lien le plus sûr avec un constat en ligne encore ouvert ; null ne dit rien. */
  proof?: ProofLevel | null
  /** 1.6.14 : route touchée par un résultat dynamique. */
  endpoint?: Endpoint | null
  /** 1.1.11 : vu seulement dans l'historique Git ; commit où l'outil l'a vu. */
  historical?: boolean
  origin_commit?: string | null
  status: string
  status_until: string | null
  is_new: boolean
  first_seen_at: string
  updated_at: string
  /** H3 (0.5) */
  epss: number | null
  epss_percentile: number | null
  kev: boolean
  kev_added: string | null
  /** 1.3.1 (W7) : maturité d'exploitation 0–3 (null : aucune source ne connaît la vulnérabilité) et exploitation avérée (KEV, EUVD, SSVC). */
  maturity?: number | null
  exploited?: boolean
  /** 1.3.1 (W14) : indice de menace 0–100 (null : inconnu ou pas une vulnérabilité). */
  threat?: number | null
  /** F16 (0.5) : groupe de résultats recoupés (null sans clé de recoupement). */
  /** J6 (0.6) : origine, et source du dernier téléversement d'un résultat externe. */
  origin: 'module' | 'external' | 'ai'
  external_source: { tool: string, version: string | null, format: string, uploaded_via: string } | null
  correlation_key: string | null
  group?: FindingGroup | null
  /** F6 (0.7) : responsables (CODEOWNERS). F4 (0.7) : règle de tri qui a posé le statut. */
  owners: string[]
  triage_rule_id: string | null
  /** P1 (1.2) : score de criticité dans la dernière analyse (0–3, null indéterminé ou non calculé) et zones. */
  criticality?: number | null
  critical_zones?: string[]
  /** 1.4.9 : raison qui le masque de la vue « À corriger » (null : à corriger). */
  mask_reason?: MaskReason | null
  /** 1.4.11 : vulnérabilités réunies sur cette ligne (grouped et by_package). */
  component?: ComponentSummary
}

const TS = (col: string) => `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

export function findingsWhere(f: Omit<FindingFilter, 'limit' | 'offset'>, params: unknown[]): string {
  const clauses: string[] = []
  const add = (sql: string, value: unknown) => {
    params.push(value)
    clauses.push(sql.replace('?', `$${params.length}`))
  }
  if (f.project_id) add('f.project_id = ?', f.project_id)
  if (f.scan_id) add('EXISTS (SELECT 1 FROM scan_findings x WHERE x.scan_id = ? AND x.finding_id = f.id)', f.scan_id)
  if (f.tool) add('f.tool = ?', f.tool)
  if (f.severity?.length) add('f.severity = ANY(?::text[])', f.severity)
  if (f.category) add('f.category = ?', f.category)
  if (f.status?.length) add(`(${EFFECTIVE_STATUS}) = ANY(?::text[])`, f.status)
  if (f.is_new !== undefined) {
    clauses.push(`${f.is_new ? '' : 'NOT '}(${IS_NEW})`)
  }
  if (f.secret !== undefined) clauses.push(`f.secret_type IS ${f.secret ? 'NOT ' : ''}NULL`)
  if (f.validity) clauses.push(validityClause(f.validity))
  if (f.scope) clauses.push(scopeClause(f.scope))
  if (f.call) clauses.push(callClause(f.call))
  if (f.proof) clauses.push(proofClause(f.proof))
  if (f.malicious !== undefined) add('f.malicious = ?', f.malicious)
  if (f.epss_min !== undefined) add('round(intel.epss::numeric, 6) >= ?::numeric', f.epss_min)
  if (f.kev !== undefined) clauses.push(f.kev ? 'intel.kev' : 'NOT intel.kev')
  if (f.origin) add('f.origin = ?', f.origin)
  if (f.owner) add('EXISTS (SELECT 1 FROM unnest(f.owners) o WHERE lower(o) = lower(?))', f.owner)
  if (f.mine) {
    params.push(f.mine.userId, f.mine.aliases)
    clauses.push(mineClause(`$${params.length - 1}`, `$${params.length}`))
  }
  const tests = testsClause(f.tests)
  if (tests) clauses.push(tests)
  const view = viewClause(f.view, f)
  if (view) clauses.push(view)
  if (f.q) {
    const like = `%${f.q.replace(/[\\%_]/g, m => `\\${m}`)}%`
    add('(f.title ILIKE ? OR f.rule_id ILIKE $X OR f.path ILIKE $X OR array_to_string(f.vuln_ids, \' \') ILIKE $X OR f.package->>\'name\' ILIKE $X)'.replace(/\$X/g, `$${params.length + 1}`), like)
  }
  return clauses.length ? `WHERE ${clauses.join(' AND ')}` : ''
}

const listColumns = (list?: ListReasons) => `f.id, f.project_id, p.slug AS project_slug, p.name AS project_name, f.fingerprint, f.tool, f.rule_id,
  f.category, f.severity, f.native_severity, f.title, f.path, f.start_line, f.vuln_ids, f.package, f.malicious,
  f.secret_type, f.secret_state, f.secret_validity, f.scope, f.vulnerable_call, ${proofLevelSql()} AS proof, f.endpoint, f.historical, f.origin_commit, ${EFFECTIVE_STATUS} AS status, to_char(f.status_until, 'YYYY-MM-DD') AS status_until,
  (${IS_NEW}) AS is_new,
  ${TS('f.created_at')} AS first_seen_at, ${TS('f.updated_at')} AS updated_at,
  ${INTEL_COLUMNS}, f.correlation_key,
  f.owners, f.triage_rule_id, ${maskReasonSql(list)} AS mask_reason, f.not_applicable,
  fc.score AS criticality, COALESCE(fc.zones, '{}') AS critical_zones,
  CASE WHEN cardinality(f.vuln_ids) > 0 THEN ${threatSql('intel', 'fc.score')} END AS threat,
  f.origin, (SELECT s.external_source FROM scans s WHERE s.id = f.last_scan_id AND f.origin = 'external') AS external_source`

const SEV_RANK = `CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END`
/**
 * Tri par défaut : paquets malveillants, CVE exploitées (KEV), puis, pour les
 * vulnérabilités (sca, container, sbom), EPSS avant la gravité (H3) ; les
 * autres résultats sont rangés par gravité. Décidé ligne par ligne.
 */
const VULN_ROW = `f.category IN ('sca', 'container', 'sbom')`
/**
 * P1 (1.2) : chemin critique, score de la dernière analyse du résultat
 * (docs/CHEMIN-CRITIQUE.md, 5.1). Un point de criticité vaut trois quarts de
 * niveau de gravité : un « medium » en zone (score 2) passe devant un « high »
 * hors zone, jamais devant un « critical » ; un secret de livraison (score 3)
 * « high » passe devant un « critical » hors zone. EPSS reste prépondérant pour les
 * vulnérabilités, et les paquets malveillants et KEV restent en tête.
 */
const CRIT_JOIN = 'LEFT JOIN finding_criticality fc ON fc.finding_id = f.id AND fc.scan_id = f.last_scan_id'
/**
 * 1.3.1 (W7, W14) : la maturité d'exploitation et la décision SSVC de la CISA
 * ajoutent jusqu'à 2,4 points aux vulnérabilités (60 points d'indice / 25) :
 * un exploit outillé (Metasploit, Nuclei) passe devant le même résultat sans
 * exploit, sans jamais baisser une gravité. Une exploitation avérée (KEV, KEV
 * de l'ENISA, SSVC « active ») range le résultat avec les KEV.
 */
/** 1.6.4 (Q4) : ce qui n'est pas livré passe après son équivalent livré ; sans conclusion, rien ne change. */
const SCOPE_POINTS = `CASE f.scope->>'scope' WHEN 'development' THEN 0.2 WHEN 'not-shipped' THEN 0.1 ELSE 0 END`
/** 1.6.8 (Q5) : une fonction vulnérable appelée hors des tests relève la priorité ; rien ne la baisse. */
const CALL_POINTS = `CASE WHEN f.vulnerable_call->>'state' = 'called' AND f.vulnerable_call->>'tests_only' = 'false' THEN CASE f.vulnerable_call->>'source' WHEN 'advisory' THEN 0.2 ELSE 0.1 END ELSE 0 END`
const PRIORITY = `COALESCE(fc.score, 0) * 0.075 + ${CALL_POINTS} - ${SCOPE_POINTS} + CASE WHEN ${VULN_ROW} THEN COALESCE(round(intel.epss::numeric, 6), 0) * 10 + ${exploitPointsSql('intel')} / 25.0 + ${SEV_RANK} / 10.0 ELSE ${SEV_RANK} / 10.0 END`

function orderBy(): string {
  // 1.6.14 (Q10) : un défaut constaté aussi en ligne passe avant les autres ; ne pas l'être ne fait rien perdre.
  return 'ORDER BY x.malicious DESC, x.exploited DESC, COALESCE(x.proof = \'proven\', false) DESC, x.priority DESC, x.sev_rank DESC, x.updated_at DESC, x.id'
}

export async function listFindings(db: Queryable, filter: FindingFilter): Promise<{ items: FindingRow[], total: number, tests_hidden: number, masked: MaskedCounts }> {
  const params: unknown[] = []
  const clause = findingsWhere(filter, params)
  const from = `FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')} ${CRIT_JOIN} ${clause}`
  // F16 : en mode groupé, un seul résultat par (projet, clé de recoupement) : le plus grave.
  // 1.4.11 : par composant, un membre exploité représente toujours sa ligne.
  const group = `PARTITION BY f.project_id, ${groupKeySql(filter)}`
  const total = await db.query<{ n: string }>(
    filter.grouped
      ? `SELECT count(*) AS n FROM (SELECT DISTINCT f.project_id, ${groupKeySql(filter)} ${from}) g`
      : `SELECT count(*) AS n ${from}`,
    params,
  )
  params.push(filter.limit, filter.offset)
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const rows = await db.query<FindingRow & { sev_rank?: number, grp_rn?: number, priority?: number }>(
    `SELECT x.* FROM (
       SELECT ${listColumns(listReasons(filter))}, ${SEV_RANK} AS sev_rank, ${PRIORITY} AS priority,
              row_number() OVER (${group} ORDER BY f.malicious DESC, ${filter.by_package ? 'COALESCE(intel.exploited, false) DESC, ' : ''}${provenSql()} DESC, ${SEV_RANK} DESC, f.id) AS grp_rn
         ${from}
     ) x ${filter.grouped ? 'WHERE x.grp_rn = 1' : ''}
     ${orderBy()}
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params,
  )
  const items = rows.rows.map(({ sev_rank: _s, grp_rn: _g, priority: _p, ...r }) => r as FindingRow)
  await attachGroups(db, items)
  if (filter.grouped && filter.by_package) await attachComponents(db, items, filter)
  return { items, total: Number(total.rows[0]?.n ?? 0), tests_hidden: await countHiddenTests(db, filter), masked: await countMasked(db, filter) }
}

/**
 * 1.4.9 : résultats masqués de la vue « À corriger » sous les mêmes filtres, par
 * raison (zéros dans une autre vue). Un groupe recoupé n'est masqué que si tous
 * ses membres le sont ; il est compté sous la raison la plus proche d'une action.
 */
export async function countMasked(db: Queryable, filter: Omit<FindingFilter, 'limit' | 'offset'>): Promise<MaskedCounts> {
  const out = noMasked()
  if (filter.view !== 'todo') return out
  const params: unknown[] = []
  const clause = findingsWhere({ ...filter, view: 'all' }, params)
  const key = filter.grouped ? groupKeySql(filter) : 'f.id::text'
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.9
  const r = await db.query<{ reason: MaskReason, n: number }>(
    `SELECT m.reason, count(*)::int AS n FROM (
       SELECT (array_agg(x.reason ORDER BY array_position(ARRAY['to-revoke', 'awaiting-fix', 'annotated', 'not-applicable', 'demoted', 'already-fixed', 'dev-only', 'practice', 'minor', 'closed'], x.reason)))[1] AS reason
         FROM (SELECT f.project_id, ${key} AS key, ${maskReasonSql(listReasons(filter))} AS reason
                 FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')} ${clause}) x
        GROUP BY x.project_id, x.key HAVING bool_and(x.reason IS NOT NULL)) m
      GROUP BY m.reason`,
    params,
  )
  for (const row of r.rows) out[row.reason] = row.n
  return out
}

/**
 * 1.1.26 : résultats de tests masqués sous les mêmes filtres (0 quand ils sont
 * affichés), pour le compteur « N résultats de tests masqués ».
 */
export async function countHiddenTests(db: Queryable, filter: Omit<FindingFilter, 'limit' | 'offset'>): Promise<number> {
  if (filter.tests === 'show' || filter.tests === 'only') return 0
  const params: unknown[] = []
  if (filter.grouped) {
    // Un groupe recoupé n'est masqué que si aucun de ses membres n'est affiché.
    const clause = findingsWhere({ ...filter, tests: 'show' }, params)
    // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
    const r = await db.query<{ n: string }>(
      `SELECT count(*) AS n FROM (SELECT 1 FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')} ${clause}
         GROUP BY f.project_id, ${groupKeySql(filter)} HAVING bool_and(${testNoiseSql()})) g`,
      params,
    )
    return Number(r.rows[0]?.n ?? 0)
  }
  const clause = findingsWhere({ ...filter, tests: 'only' }, params)
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const r = await db.query<{ n: string }>(
    `SELECT count(*) AS n FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')} ${clause}`,
    params,
  )
  return Number(r.rows[0]?.n ?? 0)
}

/**
 * 1.4.11 : clé de regroupement d'une ligne (F16) ; par composant, toutes les
 * vulnérabilités d'une même version installée d'un paquet : une mise à jour à
 * faire, une ligne. Un paquet malveillant garde sa ligne (H4).
 */
const PACKAGE_ROW = `(f.category IN ('sca', 'container', 'sbom') AND NOT f.malicious AND cardinality(f.vuln_ids) > 0
  AND f.package->>'name' IS NOT NULL AND f.package->>'version' IS NOT NULL)`
const PACKAGE_KEY = `'pkg:' || lower(COALESCE(f.package->>'ecosystem', '')) || '/' || (f.package->>'name') || '@' || (f.package->>'version')`
function groupKeySql(filter: { by_package?: boolean }): string {
  const problem = 'COALESCE(f.correlation_key, f.id::text)'
  return filter.by_package ? `(CASE WHEN ${PACKAGE_ROW} THEN ${PACKAGE_KEY} ELSE ${problem} END)` : problem
}

/** Vulnérabilités réunies sur la ligne d'un composant, sous les filtres de la liste. */
export interface ComponentSummary {
  /** Nombre de vulnérabilités distinctes (F16). */
  vulnerabilities: number
  /** Identifiants d'avis réunis, triés. */
  vuln_ids: string[]
  tools: string[]
  /** Plus petite version connue qui les corrige toutes ; null si l'une n'a pas de correctif connu. */
  fix_version: string | null
}

async function attachComponents(db: Queryable, items: FindingRow[], filter: FindingFilter): Promise<void> {
  const params: unknown[] = []
  const clause = findingsWhere(filter, params)
  params.push(items.map(i => i.id))
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.11
  const r = await db.query<{ project_id: string, key: string, rep: string | null, problem: string, tool: string, vuln_ids: string[], version: string, fixed: unknown }>(
    `WITH m AS (
       SELECT f.id, f.project_id, ${PACKAGE_KEY} AS key, COALESCE(f.correlation_key, f.id::text) AS problem, f.tool, f.vuln_ids,
              f.package->>'version' AS version, f.package->'fixed' AS fixed
         FROM findings f JOIN projects p ON p.id = f.project_id ${intelJoin('f')} ${clause ? `${clause} AND` : 'WHERE'} ${PACKAGE_ROW})
     SELECT m.*, r.id AS rep FROM m JOIN m r ON r.project_id = m.project_id AND r.key = m.key AND r.id = ANY($${params.length}::uuid[])`,
    params,
  )
  const byRep = new Map<string, typeof r.rows>()
  for (const row of r.rows) byRep.set(row.rep!, [...(byRep.get(row.rep!) ?? []), row])
  for (const i of items) {
    const rows = byRep.get(i.id)
    if (rows) i.component = summarizeComponent(rows)
  }
}

export function summarizeComponent(rows: { problem: string, tool: string, vuln_ids: string[], version: string, fixed: unknown }[]): ComponentSummary {
  const problems = new Map<string, string[]>()
  for (const r of rows) {
    const fixed = Array.isArray(r.fixed) ? r.fixed.filter((v): v is string => typeof v === 'string' && compareVersions(v, r.version) > 0) : []
    problems.set(r.problem, [...(problems.get(r.problem) ?? []), ...fixed])
  }
  // Par faille, la première version corrigée ; pour le composant, la plus haute d'entre elles.
  const needed = [...problems.values()].map(v => [...v].sort(compareVersions)[0] ?? null)
  const uniq = (xs: string[]) => [...new Set(xs)].sort((a, b) => a.localeCompare(b, 'en'))
  return {
    vulnerabilities: problems.size,
    vuln_ids: uniq(rows.flatMap(r => r.vuln_ids)),
    tools: uniq(rows.map(r => r.tool)),
    fix_version: needed.includes(null) ? null : (needed as string[]).sort(compareVersions).at(-1) ?? null,
  }
}

/** « Confirmé par N outils » : groupe de chaque résultat qui a une clé de recoupement. */
async function attachGroups(db: Queryable, items: FindingRow[]): Promise<void> {
  const groups = await groupsFor(db, items.filter(i => i.correlation_key).map(i => ({ project_id: i.project_id, key: i.correlation_key! })))
  for (const i of items) i.group = i.correlation_key ? groups.get(`${i.project_id}|${i.correlation_key}`) ?? null : null
}

export interface FindingDetail extends FindingRow {
  message: string | null
  end_line: number | null
  snippet: string | null
  /** 1.6.1 (Q1) : chemin de la donnée, de l'entrée au puits. */
  data_flow: DataFlowStep[] | null
  cwe: string[]
  status_reason: string | null
  status_by: string | null
  status_at: string | null
  secret_state_by: string | null
  secret_state_at: string | null
  first_commit: string | null
  last_commit: string | null
  accepted_expired: boolean
  /** Jours depuis la découverte d'un secret encore à révoquer (relance, F7). */
  revoke_pending_days: number | null
  scans: { id: string, number: number, ref: string, is_new: boolean, queued_at: string }[]
}

export async function getFinding(db: Queryable, id: string): Promise<FindingDetail | null> {
  const r = await db.query<FindingDetail>(
    `SELECT ${listColumns()}, f.message, f.end_line, f.snippet, f.data_flow, f.cwe, f.status_reason,
            ub.username AS status_by, ${TS('f.status_at')} AS status_at,
            us.username AS secret_state_by, ${TS('f.secret_state_at')} AS secret_state_at,
            f.first_commit, f.last_commit,
            (f.status = 'accepted' AND f.status_until < current_date) AS accepted_expired,
            CASE WHEN f.secret_state = 'to-revoke' THEN (current_date - f.created_at::date) END AS revoke_pending_days
       FROM findings f JOIN projects p ON p.id = f.project_id
       ${intelJoin('f')}
       ${CRIT_JOIN}
       LEFT JOIN users ub ON ub.id = f.status_by
       LEFT JOIN users us ON us.id = f.secret_state_by
      WHERE f.id = $1`,
    [id],
  )
  const row = r.rows[0]
  if (!row) return null
  const scans = await db.query<FindingDetail['scans'][number]>(
    `SELECT s.id, s.number, s.ref, sf.is_new, ${TS('s.queued_at')} AS queued_at
       FROM scan_findings sf JOIN scans s ON s.id = sf.scan_id
      WHERE sf.finding_id = $1 ORDER BY s.queued_at DESC LIMIT 20`,
    [id],
  )
  const detail = { ...row, scans: scans.rows }
  await attachGroups(db, [detail])
  return detail
}

export interface SummaryRow {
  project_id: string
  project_slug: string
  project_name: string
  open: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  secrets_to_revoke: number
  malicious: number
  /** 1.1.26 : résultats ouverts de tests, masqués et hors des compteurs ci-dessus. */
  tests_hidden: number
  /** 1.4.9 : résultats ouverts masqués de « À corriger » (annotés, sans correctif), hors des compteurs ci-dessus. */
  masked: number
}

/** Synthèse par projet des résultats ouverts (nouveau ou confirmé). */
export async function findingsSummary(db: Queryable): Promise<SummaryRow[]> {
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, aucune valeur extérieure, revu en 1.6.20
  const r = await db.query<SummaryRow>(
    `SELECT p.id AS project_id, p.slug AS project_slug, p.name AS project_name,
            count(f.id) FILTER (WHERE o.open)::int AS open,
            count(f.id) FILTER (WHERE o.open AND f.severity = 'critical')::int AS critical,
            count(f.id) FILTER (WHERE o.open AND f.severity = 'high')::int AS high,
            count(f.id) FILTER (WHERE o.open AND f.severity = 'medium')::int AS medium,
            count(f.id) FILTER (WHERE o.open AND f.severity = 'low')::int AS low,
            count(f.id) FILTER (WHERE o.open AND f.severity = 'info')::int AS info,
            count(f.id) FILTER (WHERE f.secret_state = 'to-revoke')::int AS secrets_to_revoke,
            count(f.id) FILTER (WHERE f.malicious AND f.status <> 'fixed')::int AS malicious,
            count(f.id) FILTER (WHERE o.open_all AND o.noise)::int AS tests_hidden,
            count(f.id) FILTER (WHERE o.open_all AND NOT COALESCE(o.noise, false) AND o.reason IS NOT NULL)::int AS masked
       FROM projects p
       LEFT JOIN findings f ON f.project_id = p.id
       ${intelJoin('f')}
       LEFT JOIN LATERAL (SELECT (${EFFECTIVE_STATUS}) IN ('new', 'confirmed') AS open_all, ${testNoiseSql()} AS noise) o0 ON true
       LEFT JOIN LATERAL (SELECT CASE WHEN o0.open_all AND NOT COALESCE(o0.noise, false) THEN ${maskReasonSql(COUNTERS)} END AS reason) o1 ON true
       LEFT JOIN LATERAL (SELECT o0.open_all, o0.noise, o1.reason, o0.open_all AND NOT COALESCE(o0.noise, false) AND o1.reason IS NULL AS open) o ON true
      WHERE p.archived_at IS NULL
      GROUP BY p.id ORDER BY p.name`,
  )
  return r.rows
}

export class TriageError extends Error {
  constructor(public code: 'E_NOT_FOUND' | 'E_MALICIOUS' | 'E_NOT_SECRET' | 'E_VALIDATION' | 'E_TRIAGE_NOT_ALLOWED', public detail?: TriageRefusal) {
    super(code)
  }
}

/** Raison d'un tri refusé (même règle que J15 pour l'approbation). */
export type TriageRefusal = 'not-human' | 'commit-author'

/**
 * Tri direct d'un opérateur. « accepted » n'en fait pas partie : accepter un
 * risque passe par une demande d'exception approuvée par un administrateur
 * (F5, J15), et seule l'approbation pose ce statut (applyApprovedAcceptance).
 */
export interface StatusChange {
  status: 'new' | 'confirmed' | 'false-positive'
  reason?: string | null
}

/** Qui trie : son compte, pour les règles « auteur du commit » et « non humain ». */
export interface Triager {
  id: number
  username: string
  email: string | null
  kind: string
}

const sameIdentity = (a: string | null | undefined, b: string | null | undefined) =>
  !!a && !!b && a.trim().replace(/^@/, '').toLowerCase() === b.trim().replace(/^@/, '').toLowerCase()

/** Auteurs connus des commits où le résultat a été vu (auteur de la PR analysée). */
export async function findingAuthors(db: Queryable, findingId: string): Promise<string[]> {
  const r = await db.query<{ author: string }>(
    `SELECT DISTINCT s.pull_request->>'author' AS author
       FROM scan_findings sf JOIN scans s ON s.id = sf.scan_id
      WHERE sf.finding_id = $1 AND s.pull_request->>'author' IS NOT NULL
      LIMIT 20`, [findingId])
  return r.rows.map(x => x.author).filter(a => !!a.trim())
}

/**
 * Un faux positif écarte le résultat du quality gate : refusé, comme une
 * approbation J15, à une identité non humaine et à l'auteur du commit concerné.
 */
export async function falsePositiveRefusal(db: Queryable, findingId: string, who: Triager | null): Promise<TriageRefusal | null> {
  if (!who || who.kind !== 'human') return 'not-human'
  const authors = await findingAuthors(db, findingId)
  return authors.some(a => sameIdentity(a, who.username) || sameIdentity(a, who.email)) ? 'commit-author' : null
}

/** Compte du trieur (null s'il n'existe plus). */
export async function loadTriager(db: Queryable, userId: number): Promise<Triager | null> {
  const r = await db.query<Triager>('SELECT id::int AS id, username, email, kind FROM users WHERE id = $1', [userId])
  return r.rows[0] ?? null
}

interface Current {
  id: string
  project_id: string
  status: string
  malicious: boolean
  secret_type: string | null
  secret_state: string | null
}

async function lockFinding(db: Queryable, id: string): Promise<Current> {
  const r = await db.query<Current>('SELECT id, project_id, status, malicious, secret_type, secret_state FROM findings WHERE id = $1 FOR UPDATE', [id])
  if (!r.rows[0]) throw new TriageError('E_NOT_FOUND')
  return r.rows[0]
}

/** Tri d'un résultat ; renvoie l'ancien statut pour l'audit. */
export async function setFindingStatus(db: Queryable, id: string, change: StatusChange, userId: number | null): Promise<{ before: Current }> {
  if (!(['new', 'confirmed', 'false-positive'] as string[]).includes(change.status)) throw new TriageError('E_VALIDATION')
  const cur = await lockFinding(db, id)
  // H4 : un paquet malveillant reste bloquant, sans exception possible.
  if (cur.malicious && change.status === 'false-positive') throw new TriageError('E_MALICIOUS')
  if (change.status === 'false-positive') {
    const refusal = await falsePositiveRefusal(db, id, userId === null ? null : await loadTriager(db, userId))
    if (refusal) throw new TriageError('E_TRIAGE_NOT_ALLOWED', refusal)
  }
  await db.query(
    // Un tri humain reprend la main sur une règle F4 : sa révocation ne le défera pas.
    `UPDATE findings SET status = $2, status_reason = $3, status_until = NULL, status_by = $4, status_at = now(), updated_at = now(),
            triage_rule_id = NULL
      WHERE id = $1`,
    [id, change.status, change.reason ? redact(change.reason) : null, userId],
  )
  return { before: cur }
}

/**
 * Seul chemin qui pose « accepted » : l'approbation d'une exception de type
 * « finding » (decideException), avec la date de fin et le motif approuvés.
 * Renvoie l'ancien statut, ou null si le résultat n'existe plus ou est malveillant.
 */
export async function applyApprovedAcceptance(db: Queryable, id: string, approved: { until: string, reason: string, deciderId: number }): Promise<{ before: Current } | null> {
  const r = await db.query<Current>('SELECT id, project_id, status, malicious, secret_type, secret_state FROM findings WHERE id = $1 FOR UPDATE', [id])
  const cur = r.rows[0]
  if (!cur || cur.malicious) return null
  await db.query(
    `UPDATE findings SET status = 'accepted', status_reason = $2, status_until = $3::date, status_by = $4, status_at = now(), updated_at = now(),
            triage_rule_id = NULL
      WHERE id = $1`,
    [id, redact(approved.reason), approved.until, approved.deciderId],
  )
  return { before: cur }
}

/** Suivi d'un secret (F7) : à révoquer → révoqué ou faux positif, avec date et auteur. */
export async function setSecretState(db: Queryable, id: string, state: 'to-revoke' | 'revoked' | 'false-positive', userId: number | null): Promise<{ before: Current }> {
  const cur = await lockFinding(db, id)
  if (!cur.secret_type) throw new TriageError('E_NOT_SECRET')
  // H4 : « pas un secret » classerait faux positif un résultat malveillant.
  if (cur.malicious && state === 'false-positive') throw new TriageError('E_MALICIOUS')
  // « Pas un secret » est un faux positif : même règle que le tri (J15).
  if (state === 'false-positive') {
    const refusal = await falsePositiveRefusal(db, id, userId === null ? null : await loadTriager(db, userId))
    if (refusal) throw new TriageError('E_TRIAGE_NOT_ALLOWED', refusal)
  }
  await db.query(
    `UPDATE findings SET secret_state = $2, secret_state_by = $3, secret_state_at = now(), updated_at = now(),
            status = CASE WHEN $2 = 'false-positive' THEN 'false-positive'
                          WHEN status = 'false-positive' THEN 'new' ELSE status END,
            status_by = CASE WHEN $2 = 'false-positive' OR status = 'false-positive' THEN $3 ELSE status_by END,
            status_at = CASE WHEN $2 = 'false-positive' OR status = 'false-positive' THEN now() ELSE status_at END,
            status_until = CASE WHEN $2 = 'false-positive' OR status = 'false-positive' THEN NULL ELSE status_until END
      WHERE id = $1`,
    [id, state, userId],
  )
  return { before: cur }
}
