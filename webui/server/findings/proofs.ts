// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.14 (Q10) : preuve croisée SAST et DAST. Relie un défaut lu dans le code à
// une faille de même nature constatée sur l'application en ligne, par la route
// que le code déclare (surface-index), le chemin de la donnée (Q1) et les
// chemins d'attaque (P2) ; ou, pour un composant, par la même CVE. Calcul
// déterministe, sans IA, sur des données déjà en base. Ne change ni gravité ni
// verdict : relève la priorité, ne la baisse jamais.

import type pg from 'pg'
import type { Endpoint, Proof, ProofBasis, ProofBlocker, ProofFilter, ProofLevel, ProofOverview, ProofProject, ProofRoute, ProofSide } from '#shared/proofs'
import { accessConclusive, ACCESS_STATES } from '#shared/online'
import { isTestPath } from '#shared/test-paths'
import type { SurfaceData, SurfaceRoute } from '../surface/parse'
import { withTransaction, type Queryable } from '../utils/db'

/** Natures de faille qu'un test en ligne peut constater, par CWE. */
const FAMILIES: Record<string, readonly number[]> = {
  sql: [89, 564],
  nosql: [943],
  xss: [79, 80, 83, 87],
  redirect: [601],
  path: [22, 23, 36, 73, 98],
  command: [77, 78, 88],
  code: [94, 95, 96, 917, 1336],
  ssrf: [918],
  xxe: [611],
  deserialization: [502],
  ldap: [90],
  xpath: [643],
}
const FAMILY_OF = new Map<string, string>(Object.entries(FAMILIES).flatMap(([f, ids]) => ids.map(id => [`CWE-${id}`, f] as const)))
const FAMILY_CWES = [...FAMILY_OF.keys()]
export const familiesOf = (cwe: readonly string[]): Set<string> => new Set(cwe.flatMap(c => FAMILY_OF.get(c.toUpperCase()) ?? []))

const MAX_CODE = 5000
const MAX_ONLINE = 2000
const MAX_PROOFS = 5000
const MAX_PER_FINDING = 10
/** Liens gardés avant tri : au-delà, la comparaison s'arrête. */
const MAX_PAIRS = 100_000

// ------------------------------------------------------------- routes

/** Segments d'un chemin ; null : segment variable (:id, {id}, <int:id>, [id]), '*' : tout le reste. */
function routeSegments(path: string): (string | null)[] {
  return path.split('/').filter(Boolean).map((s) => {
    if (s.startsWith('*') || s.startsWith('<path:') || s.endsWith('*}') || /^\[\[?\.\.\./.test(s) || /^\{\w*\*/.test(s) || /^:\w+\*$/.test(s)) return '*'
    return /[:{<[(*?\\]/.test(s) ? null : s
  })
}

const decode = (s: string) => {
  try {
    return decodeURIComponent(s)
  }
  catch {
    return s
  }
}
const pathSegments = (path: string) => path.split('/').filter(Boolean).map(decode)

/** Nombre de segments littéraux reconnus, ou -1 si la route ne sert pas ce chemin. */
function score(route: (string | null)[], path: string[]): number {
  let literal = 0
  for (const [i, seg] of route.entries()) {
    if (seg === '*') return literal
    if (i >= path.length) return -1
    if (seg === null) continue
    if (seg !== path[i]) return -1
    literal++
  }
  return route.length === path.length ? literal : -1
}

const servesMethod = (route: string, method: string | null) =>
  route === 'ANY' || !method || route === method || (method === 'HEAD' && route === 'GET')

/**
 * Routes du code qui servent une adresse, les plus précises seulement (comme un
 * routeur). `exact` faux : la route est servie sous un préfixe que le code ne
 * dit pas (routeur monté, proxy) ; il faut alors un segment littéral.
 */
export function routesFor(routes: SurfaceRoute[], endpoint: { method: string | null, path: string }, basePath = '/'): { routes: SurfaceRoute[], exact: boolean } {
  const full = pathSegments(endpoint.path)
  const base = pathSegments(basePath)
  const inside = base.length > 0 && base.every((s, i) => full[i] === s)
  const usable = routes.filter(r => servesMethod(r.method, endpoint.method)).map(r => ({ r, segs: routeSegments(r.path) }))
  const best = (paths: string[][], min: number) => {
    let top = min
    let found: SurfaceRoute[] = []
    for (const { r, segs } of usable) {
      const n = Math.max(...paths.map(p => score(segs, p)))
      if (n < top) continue
      if (n > top) found = []
      top = n
      found.push(r)
    }
    return found
  }
  const exact = best(inside ? [full, full.slice(base.length)] : [full], 0)
  // Une route attrape-tout sert l'adresse sans dire laquelle : jamais une certitude.
  if (exact.length) return { routes: exact, exact: !exact.some(r => routeSegments(r.path).includes('*')) }
  const suffixes = full.slice(1).map((_, i) => full.slice(i + 1))
  return { routes: suffixes.length ? best(suffixes, 1) : [], exact: false }
}

/**
 * Routes dont la fonction contient cette ligne : la dernière déclarée avant elle
 * dans le fichier, avec les autres décorateurs Python posés juste au-dessus.
 */
export function enclosingRoutes(routes: SurfaceRoute[], file: string, line: number): SurfaceRoute[] {
  const before = routes.filter(r => r.file === file && r.line <= line).sort((a, b) => b.line - a.line)
  const out: SurfaceRoute[] = []
  let at = before[0]?.line
  for (const r of before) {
    if (at === undefined || (r.line !== at && !(r.language === 'python' && r.line === at - 1))) break
    out.push(r)
    at = r.line
  }
  return out
}

// ------------------------------------------------------------- rapprochement

export interface CodeFinding {
  id: string
  cwe: string[]
  path: string | null
  start_line: number | null
  snippet: string | null
  data_flow: { path: string, line: number, snippet: string }[] | null
  /** Fichiers de route depuis lesquels le fichier du résultat est importé (P2). */
  entry_files: string[]
}
export interface OnlineFinding {
  id: string
  cwe: string[]
  endpoint: Endpoint | null
  /** Résultat « IA » non confirmé par une personne : jamais une preuve (section 3.5). */
  unconfirmed_ai: boolean
  confirmed: boolean
  /** Chemin de l'adresse déclarée de l'application. */
  base_path: string
}
export interface ProofRow { finding_id: string, online_id: string, level: ProofLevel, basis: ProofBasis, route: ProofRoute | null }

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/**
 * La donnée suivie (Q1) entre-t-elle par le champ attaqué ? Sans chemin de
 * donnée, un nom présent dans l'extrait ne prouve rien (« WHERE id = 5 »).
 */
function readsParam(f: CodeFinding, param: string): boolean {
  const source = f.data_flow?.[0]
  return !!source && new RegExp(`(?<![\\w-])${escapeRe(param)}(?![\\w-])`).test(source.snippet)
}

const asRoute = (r: SurfaceRoute): ProofRoute => ({ method: r.method, path: r.path, file: r.file, line: r.line })

/** Liens entre les défauts du code et les constats en ligne d'un projet, pour la carte des routes d'un commit. */
export function matchByRoute(code: CodeFinding[], online: OnlineFinding[], routes: SurfaceRoute[]): ProofRow[] {
  const byFamily = new Map<string, CodeFinding[]>()
  const places = new Map<string, SurfaceRoute[]>()
  for (const f of code) {
    for (const fam of familiesOf(f.cwe)) byFamily.set(fam, [...(byFamily.get(fam) ?? []), f])
    // La route est celle où la donnée entre ; sans chemin de donnée, celle du résultat.
    const at = f.data_flow?.[0] ?? { path: f.path, line: f.start_line }
    places.set(f.id, at.path && at.line ? enclosingRoutes(routes, at.path, at.line) : [])
  }
  const out: ProofRow[] = []
  for (const o of online) {
    if (out.length > MAX_PAIRS) break
    if (!o.endpoint || !(o.endpoint.observed || o.confirmed)) continue
    const served = routesFor(routes, o.endpoint, o.base_path)
    if (!served.routes.length) continue
    const files = new Set(served.routes.map(r => r.file))
    const same = [...new Set([...familiesOf(o.cwe)].flatMap(fam => byFamily.get(fam) ?? []))]
    for (const f of same) {
      const route = places.get(f.id)!.find(r => served.routes.includes(r))
      if (route) {
        const { param } = o.endpoint
        // Une même déclaration peut servir plusieurs méthodes ; deux déclarations laissent un doute.
        const single = served.routes.every(r => r.file === route.file && r.line === route.line)
        const sure = served.exact && single && o.endpoint.observed && !o.unconfirmed_ai && !!param && readsParam(f, param)
        out.push({ finding_id: f.id, online_id: o.id, level: sure ? 'proven' : 'probable', basis: 'route', route: asRoute(route) })
        continue
      }
      // Un défaut placé avec certitude sur une autre route n'est pas celui que le test a touché.
      if (places.get(f.id)!.length) continue
      const file = f.entry_files.find(e => files.has(e))
      if (file) out.push({ finding_id: f.id, online_id: o.id, level: 'probable', basis: 'import', route: asRoute(served.routes.find(r => r.file === file)!) })
    }
  }
  return out
}

// ------------------------------------------------------------- calcul

const pathOf = (url: string | null) => {
  try {
    return url ? new URL(url).pathname : '/'
  }
  catch {
    return '/'
  }
}

const UNCONFIRMED_AI = (a: string) => `(${a}.origin = 'ai' AND ${a}.ai_confirmed_at IS NULL)`

/**
 * Fin d'analyse (code ou application) : liens du projet recalculés d'un bloc.
 * Ne lève jamais. Un résultat traité ensuite sort des listes sans recalcul.
 * Lecture et écriture sous un même verrou : deux analyses du projet peuvent finir ensemble.
 */
export async function recordProofs(db: pg.Pool, input: { projectId: string }): Promise<number> {
  try {
    return await withTransaction(db, async (q) => {
      await q.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 10))', [`proofs:${input.projectId}`])
      const online = (await q.query<Omit<OnlineFinding, 'base_path'> & { url: string | null }>(
        `SELECT f.id, f.cwe, f.endpoint, (f.status = 'confirmed') AS confirmed, ${UNCONFIRMED_AI('f')} AS unconfirmed_ai, t.url
         FROM findings f LEFT JOIN scans s ON s.id = f.last_scan_id LEFT JOIN dast_targets t ON t.id = s.dast_target_id
        WHERE f.project_id = $1 AND f.category = 'dast' AND f.status NOT IN ('fixed', 'false-positive') AND f.endpoint IS NOT NULL
          AND f.cwe && $2::text[]
        ORDER BY f.updated_at DESC, f.id LIMIT $3`, [input.projectId, FAMILY_CWES, MAX_ONLINE])).rows
        .map(({ url, ...o }): OnlineFinding => ({ ...o, base_path: pathOf(url) }))
      const rows = online.length ? await routeProofs(q, input.projectId, online) : []
      rows.push(...await cveProofs(q, input.projectId))
      const kept = capped(rows)
      await write(q, input.projectId, kept)
      return kept.length
    })
  }
  catch (err) {
    console.error('[findings] proofs not recorded:', (err as Error).message)
    return 0
  }
}

/** Chaque résultat est lu avec la carte des routes du commit où il a été vu : les numéros de ligne sont ceux de ce commit. */
async function routeProofs(db: Queryable, projectId: string, online: OnlineFinding[]): Promise<ProofRow[]> {
  const code = (await db.query<CodeFinding & { last_commit: string }>(
    `SELECT f.id, f.cwe, f.path, f.start_line, f.snippet, f.data_flow, f.last_commit,
            ARRAY(SELECT DISTINCT cp.entry->>'file' FROM critical_paths cp WHERE cp.finding_id = f.id AND cp.scan_id = f.last_scan_id AND cp.kind = 'sink') AS entry_files
       FROM findings f
      WHERE f.project_id = $1 AND f.category = 'sast' AND f.status NOT IN ('fixed', 'false-positive') AND f.last_commit IS NOT NULL
        AND f.cwe && $2::text[]
      ORDER BY f.updated_at DESC, f.id LIMIT $3`, [projectId, FAMILY_CWES, MAX_CODE])).rows
    .filter(f => !f.path || !isTestPath(f.path))
  const commits = [...new Set(code.map(f => f.last_commit))]
  const maps = await db.query<{ commit_sha: string, data: SurfaceData }>(
    'SELECT commit_sha, data FROM attack_surfaces WHERE project_id = $1 AND commit_sha = ANY($2::text[])', [projectId, commits])
  return maps.rows.flatMap(m => matchByRoute(code.filter(f => f.last_commit === m.commit_sha), online, m.data.routes))
}

/** Une CVE d'un composant à laquelle l'application a répondu (modèle Nuclei de cette CVE). */
async function cveProofs(db: Queryable, projectId: string): Promise<ProofRow[]> {
  return (await db.query<ProofRow>(
    `SELECT DISTINCT f.id AS finding_id, o.id AS online_id, 'proven' AS level, 'cve' AS basis, NULL::jsonb AS route
       FROM findings o JOIN findings f ON f.project_id = o.project_id AND f.vuln_ids && o.vuln_ids
      WHERE o.project_id = $1 AND o.category = 'dast' AND cardinality(o.vuln_ids) > 0 AND o.status NOT IN ('fixed', 'false-positive')
        AND COALESCE(o.endpoint->>'observed', 'false') = 'true' AND NOT ${UNCONFIRMED_AI('o')}
        AND f.category IN ('sca', 'container', 'sbom') AND f.status NOT IN ('fixed', 'false-positive')
      LIMIT $2`, [projectId, MAX_PROOFS])).rows
}

/** Au plus quelques liens par résultat, les plus sûrs d'abord. */
function capped(rows: ProofRow[]): ProofRow[] {
  const seen = new Map<string, number>()
  return [...rows].sort((a, b) => Number(b.level === 'proven') - Number(a.level === 'proven')).filter((r) => {
    const n = (seen.get(r.finding_id) ?? 0) + 1
    seen.set(r.finding_id, n)
    return n <= MAX_PER_FINDING
  }).slice(0, MAX_PROOFS)
}

async function write(q: Queryable, projectId: string, rows: ProofRow[]): Promise<void> {
  await q.query('DELETE FROM finding_proofs WHERE finding_id IN (SELECT id FROM findings WHERE project_id = $1)', [projectId])
  if (!rows.length) return
  await q.query(
    `INSERT INTO finding_proofs (finding_id, online_id, level, basis, route)
     SELECT x.finding_id, x.online_id, x.level, x.basis, NULLIF(x.route, 'null'::jsonb)
       FROM jsonb_to_recordset($1::jsonb) AS x(finding_id uuid, online_id uuid, level text, basis text, route jsonb)
     ON CONFLICT DO NOTHING`, [JSON.stringify(rows)])
}

// ------------------------------------------------------------- lecture

/** Un lien ne vaut que tant que les deux résultats sont ouverts. */
const OPEN = (a: string) => `(${a}.status IN ('new', 'confirmed') OR (${a}.status = 'accepted' AND ${a}.status_until < current_date))`
const linked = (levels: string) => `(SELECT pr.finding_id FROM finding_proofs pr JOIN findings po ON po.id = pr.online_id WHERE pr.level IN (${levels}) AND ${OPEN('po')})`

/** Prouvé en ligne (sous-requête non corrélée : calculée une fois, gardée en table de hachage). */
export const provenSql = (f = 'f'): string => `(${OPEN(f)} AND ${f}.id IN ${linked(`'proven'`)})`
export const proofLevelSql = (f = 'f'): string => `(CASE WHEN ${provenSql(f)} THEN 'proven' WHEN ${OPEN(f)} AND ${f}.id IN ${linked(`'probable'`)} THEN 'probable' END)`

export function proofClause(filter: ProofFilter): string {
  if (filter === 'proven') return provenSql()
  if (filter === 'probable') return `COALESCE(${proofLevelSql()} = 'probable', false)`
  return `(${OPEN('f')} AND f.id IN ${linked(`'proven', 'probable'`)})`
}

const SIDE = (a: string) => `jsonb_build_object('id', ${a}.id, 'title', ${a}.title, 'severity', ${a}.severity, 'tool', ${a}.tool, 'path', ${a}.path, 'start_line', ${a}.start_line)`
const PROOF = `pr.level, pr.basis, pr.route, ${SIDE('c')} AS code,
  ${SIDE('o')} || jsonb_build_object('endpoint', o.endpoint, 'seen_at', to_char(COALESCE(s.finished_at, o.updated_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'application', CASE WHEN t.id IS NOT NULL THEN jsonb_build_object('id', t.id, 'name', t.name) END) AS online`
const PROOF_FROM = `finding_proofs pr JOIN findings c ON c.id = pr.finding_id JOIN findings o ON o.id = pr.online_id
  LEFT JOIN scans s ON s.id = o.last_scan_id LEFT JOIN dast_targets t ON t.id = s.dast_target_id`
const SEV = (a: string) => `array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], ${a}.severity)`

/** Liens d'un résultat, vus du code ou de l'application. */
export async function findingProofs(db: Queryable, findingId: string): Promise<Proof[]> {
  const { rows } = await db.query<Proof>(
    `SELECT ${PROOF} FROM ${PROOF_FROM}
      WHERE (pr.finding_id = $1 AND ${OPEN('o')}) OR (pr.online_id = $1 AND ${OPEN('c')})
      ORDER BY (pr.level = 'proven') DESC, ${SEV('o')}, ${SEV('c')}, o.id, c.id LIMIT 50`, [findingId])
  return rows
}

const PAGE_LIMIT = 500

export async function proofOverview(db: Queryable, projectId: string | null): Promise<ProofOverview> {
  const { rows } = await db.query<Proof & { project_id: string, project_name: string }>(
    `SELECT p.id AS project_id, p.name AS project_name, ${PROOF} FROM ${PROOF_FROM} JOIN projects p ON p.id = c.project_id
      WHERE p.archived_at IS NULL AND ($1::uuid IS NULL OR p.id = $1) AND ${OPEN('o')} AND ${OPEN('c')}
      ORDER BY (pr.level = 'proven') DESC, ${SEV('c')}, c.id, ${SEV('o')}, o.id LIMIT $2`, [projectId, PAGE_LIMIT + 1])
  const items = new Map<string, ProofOverview['items'][number]>()
  for (const { project_id, project_name, ...proof } of rows.slice(0, PAGE_LIMIT)) {
    const cur = items.get(proof.code.id)
    if (cur) cur.proofs.push(proof)
    else items.set(proof.code.id, { project_id, project_name, code: proof.code satisfies ProofSide, level: proof.level, proofs: [proof] })
  }
  return { items: [...items.values()], truncated: rows.length > PAGE_LIMIT, projects: await proofProjects(db, projectId) }
}

/** Par projet : combien de défauts pourraient être constatés en ligne, et ce qui l'empêche. */
async function proofProjects(db: Queryable, projectId: string | null): Promise<ProofProject[]> {
  const { rows } = await db.query<Omit<ProofProject, 'blocker'> & { targets: number, reached: boolean, active: boolean, routes: number }>(
    `WITH reached AS (
       SELECT s.project_id, bool_or(s.dast_mode = 'active') AS active FROM scans s JOIN dast_access a ON a.scan_id = s.id
        WHERE s.status = 'done' AND a.state = ANY($3::text[]) GROUP BY 1)
     SELECT p.id AS project_id, p.name AS project_name, count(*)::int AS candidates,
            count(*) FILTER (WHERE ${provenSql()})::int AS proven,
            count(*) FILTER (WHERE ${proofClause('probable')})::int AS probable,
            (SELECT count(*)::int FROM dast_targets t WHERE t.project_id = p.id AND t.state <> 'removed') AS targets,
            bool_or(r.project_id IS NOT NULL) AS reached, COALESCE(bool_or(r.active), false) AS active,
            COALESCE((SELECT jsonb_array_length(a.data->'routes') FROM attack_surfaces a WHERE a.project_id = p.id ORDER BY a.created_at DESC, a.id LIMIT 1), 0) AS routes
       FROM findings f JOIN projects p ON p.id = f.project_id LEFT JOIN reached r ON r.project_id = p.id
      WHERE p.archived_at IS NULL AND ($1::uuid IS NULL OR p.id = $1) AND ${OPEN('f')}
        AND ((f.category = 'sast' AND f.cwe && $2::text[]) OR ${provenSql()})
      GROUP BY p.id ORDER BY count(*) DESC, p.name LIMIT 200`,
    [projectId, FAMILY_CWES, ACCESS_STATES.filter(accessConclusive)])
  return rows.map(({ targets, reached, active, routes, ...r }) => ({
    ...r,
    blocker: ((): ProofBlocker | null => {
      if (!targets && !reached) return 'no-application'
      if (!reached) return 'never-reached'
      if (!active) return 'passive-only'
      return routes ? null : 'no-routes'
    })(),
  }))
}
