// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.5 (docs/VEILLE.md, W11) : alertes de sécurité ouvertes des forges,
// lues en lecture seule et comparées aux résultats de Scanoria. Une alerte
// que Scanoria ne voit pas est un trou de couverture (G15, « forge-only »),
// jamais un résultat du verdict.
//   - GitHub : alertes Dependabot (REST, pagination par curseur), avec le
//     droit « Dependabot alerts : lecture » de l'application J1 (demandé à la
//     création ; à ajouter à la main sur une application existante) ou un
//     jeton qui l'a ;
//   - GitLab : vulnérabilités d'analyse des dépendances (GraphQL), seulement
//     là où la forge les expose (édition Ultimate) ; sinon « non disponible » ;
//   - Forgejo : aucune API d'alertes : « non pris en charge », sans appel.
// Chaque projet est relu toutes les 6 heures au plus, 10 projets par passe.
// Rien n'est écrit dans la forge.

import type { Queryable } from '../utils/db'
import { mergeCoverageGaps } from '../findings/coverage'
import type { Severity } from '#shared/analysis'
import { ForgeError, forgeGetJson, forgeSendJson, type ForgeRequest } from './http'
import { forgeAccess, getForge } from './index'
import { githubApiBase } from './github'
import { gitlabApiBase } from './gitlab'
import { checkFullName, type ForgeAccess } from './types'

export const ALERT_SOURCES = ['dependabot', 'gitlab'] as const
export type AlertSource = (typeof ALERT_SOURCES)[number]
export const ALERT_STATES = ['ok', 'permission-missing', 'unavailable', 'unsupported', 'error'] as const
export type AlertState = (typeof ALERT_STATES)[number]

export const ALERTS_EVERY = `interval '6 hours'`
export const ALERT_PROJECTS_PER_PASS = 10
export const MAX_ALERT_PAGES = 5
const PAGE = 100

export interface ForgeAlert {
  source: AlertSource
  key: string
  ids: string[]
  ecosystem: string | null
  package: string
  manifest: string | null
  severity: Severity
  summary: string | null
  url: string | null
  created_on: string | null
}

export interface AlertRead {
  state: AlertState
  detail: string | null
  alerts: ForgeAlert[]
  truncated: boolean
}

const ADVISORY_RE = /^(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/i
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/g
const SEVERITY: Record<string, Severity> = { critical: 'critical', high: 'high', medium: 'medium', moderate: 'medium', low: 'low', info: 'info', unknown: 'info' }

const str = (v: unknown, max: number): string | null => {
  if (typeof v !== 'string') return null
  const s = v.replace(CONTROL_RE, ' ').trim()
  return s ? s.slice(0, max) : null
}
const httpsUrl = (v: unknown): string | null => (typeof v === 'string' && v.length <= 600 && /^https:\/\/[^\s]+$/.test(v) ? v : null)
const isoDate = (v: unknown): string | null => (typeof v === 'string' && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null)

/** Identifiants d'avis normalisés (CVE en majuscules, GHSA en minuscules après le préfixe), 20 au plus. */
export function advisoryIds(values: unknown[]): string[] {
  const out = new Set<string>()
  for (const v of values) {
    if (typeof v !== 'string' || !ADVISORY_RE.test(v.trim())) continue
    const t = v.trim()
    out.add(/^ghsa/i.test(t) ? `GHSA${t.slice(4).toLowerCase()}` : t.toUpperCase())
    if (out.size >= 20) break
  }
  return [...out]
}

/** Valeur à un chemin d'un objet inconnu (undefined si absente). */
function at(v: unknown, ...path: string[]): unknown {
  let cur = v
  for (const k of path) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return undefined
    cur = (cur as Record<string, unknown>)[k]
  }
  return cur
}
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

/** Alerte Dependabot (REST) ; null si elle est mal formée ou sans identifiant d'avis. */
export function dependabotAlert(raw: unknown): ForgeAlert | null {
  const num = at(raw, 'number')
  if (typeof num !== 'number' || !Number.isSafeInteger(num) || num <= 0 || at(raw, 'state') !== 'open') return null
  const ids = advisoryIds([at(raw, 'security_advisory', 'ghsa_id'), at(raw, 'security_advisory', 'cve_id'),
    ...list(at(raw, 'security_advisory', 'identifiers')).map(i => at(i, 'value'))])
  const pkg = str(at(raw, 'dependency', 'package', 'name'), 300)
  if (!ids.length || !pkg) return null
  const sev = at(raw, 'security_vulnerability', 'severity') ?? at(raw, 'security_advisory', 'severity')
  return {
    source: 'dependabot',
    key: String(num),
    ids,
    ecosystem: str(at(raw, 'dependency', 'package', 'ecosystem'), 40),
    package: pkg,
    manifest: str(at(raw, 'dependency', 'manifest_path'), 500),
    severity: SEVERITY[String(sev ?? '').toLowerCase()] ?? 'info',
    summary: str(at(raw, 'security_advisory', 'summary'), 300),
    url: httpsUrl(at(raw, 'html_url')),
    created_on: isoDate(at(raw, 'created_at')),
  }
}

/** Vulnérabilité d'analyse des dépendances de GitLab (GraphQL) ; null si mal formée. */
export function gitlabVulnerability(raw: unknown): ForgeAlert | null {
  const gid = at(raw, 'id')
  const num = typeof gid === 'string' ? /^gid:\/\/gitlab\/Vulnerability\/(\d{1,19})$/.exec(gid)?.[1] : undefined
  const ids = advisoryIds(list(at(raw, 'identifiers')).flatMap(i => [at(i, 'externalId'), at(i, 'name')]))
  const pkg = str(at(raw, 'location', 'dependency', 'package', 'name'), 300)
  if (!num || !ids.length || !pkg) return null
  return {
    source: 'gitlab',
    key: num,
    ids,
    ecosystem: null,
    package: pkg,
    manifest: str(at(raw, 'location', 'file'), 500),
    severity: SEVERITY[String(at(raw, 'severity') ?? '').toLowerCase()] ?? 'info',
    summary: str(at(raw, 'title'), 300),
    url: httpsUrl(at(raw, 'webUrl')),
    created_on: isoDate(at(raw, 'detectedAt')),
  }
}

/** Erreur de lecture → état affiché (jamais le message brut de la forge). */
export function stateOfError(err: unknown): { state: AlertState, detail: string } {
  if (err instanceof ForgeError) {
    if (err.code === 'E_FORGE_AUTH') return { state: 'permission-missing', detail: `${err.code}${err.status ? ` (${err.status})` : ''}` }
    if (err.code === 'E_FORGE_NOT_FOUND') return { state: 'unavailable', detail: err.code }
    return { state: 'error', detail: err.code }
  }
  return { state: 'error', detail: 'E_INTERNAL' }
}

/** Page suivante de l'en-tête Link, seulement vers la même API et le même point d'accès. */
export function nextLink(link: string | null, api: string): string | null {
  const m = link ? /<([^>]+)>;\s*rel="next"/.exec(link) : null
  if (!m) return null
  try {
    const next = new URL(m[1]!)
    const base = new URL(api)
    const prefix = base.pathname.replace(/\/$/, '')
    if (next.origin !== base.origin || next.username || next.password || !next.pathname.startsWith(`${prefix}/`) || !next.pathname.endsWith('/dependabot/alerts')) return null
    return next.toString()
  }
  catch {
    return null
  }
}

export async function readGithubAlerts(access: ForgeAccess, repo: string): Promise<AlertRead> {
  const api = githubApiBase(access.base_url)
  const req: ForgeRequest = { token: access.token, authScheme: 'Bearer', accept: 'application/vnd.github+json', headers: { 'x-github-api-version': '2022-11-28' } }
  const parts = checkFullName(repo).split('/').map(encodeURIComponent)
  let url: string | null = `${api}/repos/${parts.join('/')}/dependabot/alerts?state=open&per_page=${PAGE}`
  const alerts: ForgeAlert[] = []
  let pages = 0
  while (url && pages < MAX_ALERT_PAGES) {
    const { data, headers } = await forgeGetJson<unknown[]>(url, req)
    pages++
    for (const raw of Array.isArray(data) ? data : []) {
      const a = dependabotAlert(raw)
      if (a) alerts.push(a)
    }
    url = nextLink(headers.get('link'), api)
  }
  return { state: 'ok', detail: null, alerts, truncated: url !== null }
}

const GITLAB_QUERY = `query($fullPath: ID!, $after: String) {
  project(fullPath: $fullPath) {
    vulnerabilities(state: [DETECTED, CONFIRMED], reportType: [DEPENDENCY_SCANNING], first: ${PAGE}, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes {
        id title severity webUrl detectedAt
        identifiers { externalType externalId name }
        location { ... on VulnerabilityLocationDependencyScanning { file dependency { version package { name } } } }
      }
    }
  }
}`

export async function readGitlabAlerts(access: ForgeAccess, repo: string): Promise<AlertRead> {
  const api = gitlabApiBase(access.base_url).replace(/\/api\/v4\/?$/, '')
  const req: ForgeRequest = { token: access.token, authScheme: 'Bearer' }
  const alerts: ForgeAlert[] = []
  let after: string | null = null
  for (let page = 0; page < MAX_ALERT_PAGES; page++) {
    const { data } = await forgeSendJson<unknown>(`${api}/api/graphql`, req, {
      method: 'POST', json: { query: GITLAB_QUERY, variables: { fullPath: checkFullName(repo), after } },
    })
    const project = at(data, 'data', 'project')
    if (project === null) return { state: 'unavailable', detail: 'E_FORGE_NOT_FOUND', alerts: [], truncated: false }
    const conn = at(project, 'vulnerabilities')
    // Champ absent (édition sans analyse des dépendances) ou refusé : non disponible ici.
    if (!conn || typeof conn !== 'object') return { state: 'unsupported', detail: Array.isArray(at(data, 'errors')) ? 'graphql-error' : 'no-vulnerabilities', alerts: [], truncated: false }
    for (const raw of list(at(conn, 'nodes'))) {
      const a = gitlabVulnerability(raw)
      if (a) alerts.push(a)
    }
    const cursor = at(conn, 'pageInfo', 'endCursor')
    if (at(conn, 'pageInfo', 'hasNextPage') !== true || typeof cursor !== 'string' || cursor.length > 500) return { state: 'ok', detail: null, alerts, truncated: false }
    after = cursor
  }
  return { state: 'ok', detail: null, alerts, truncated: true }
}

/** Lecture des alertes d'un dépôt, selon la forge ; ne lève pas. */
export async function readForgeAlerts(access: ForgeAccess, repo: string): Promise<AlertRead> {
  if (access.kind === 'forgejo') return { state: 'unsupported', detail: 'forgejo', alerts: [], truncated: false }
  if (!access.token) return { state: 'permission-missing', detail: 'no-token', alerts: [], truncated: false }
  try {
    return access.kind === 'github' ? await readGithubAlerts(access, repo) : await readGitlabAlerts(access, repo)
  }
  catch (err) {
    return { ...stateOfError(err), alerts: [], truncated: false }
  }
}

/** Remplace les alertes du projet (état ok seulement) et enregistre l'état de la lecture. */
export async function storeForgeAlerts(db: Queryable, projectId: string, read: AlertRead, now = new Date()): Promise<void> {
  if (read.state === 'ok') {
    const seen = new Map(read.alerts.map(a => [`${a.source}:${a.key}`, a]))
    const list = [...seen.values()]
    // Une seule instruction : les alertes fermées partent et les ouvertes sont
    // remplacées ensemble, jamais une liste à moitié écrite.
    await db.query(
      `WITH incoming AS (
         SELECT * FROM jsonb_to_recordset($2::jsonb) AS x(source text, key text, ids text[], ecosystem text, package text,
                                                         manifest text, severity text, summary text, url text, created_on timestamptz)
       ), gone AS (
         DELETE FROM forge_alerts a WHERE a.project_id = $1
            AND NOT EXISTS (SELECT 1 FROM incoming i WHERE i.source = a.source AND i.key = a.alert_key)
       )
       INSERT INTO forge_alerts (project_id, source, alert_key, ids, ecosystem, package, manifest, severity, summary, url, created_on, fetched_at)
       SELECT $1, i.source, i.key, i.ids, i.ecosystem, i.package, i.manifest, i.severity, i.summary, i.url, i.created_on, $3 FROM incoming i
       ON CONFLICT (project_id, source, alert_key) DO UPDATE SET ids = EXCLUDED.ids, ecosystem = EXCLUDED.ecosystem, package = EXCLUDED.package,
         manifest = EXCLUDED.manifest, severity = EXCLUDED.severity, summary = EXCLUDED.summary, url = EXCLUDED.url,
         created_on = EXCLUDED.created_on, fetched_at = EXCLUDED.fetched_at`,
      [projectId, JSON.stringify(list), now])
  }
  const count = read.state === 'ok' ? new Set(read.alerts.map(a => `${a.source}:${a.key}`)).size : 0
  await db.query(
    `INSERT INTO forge_alert_state (project_id, state, detail, alerts, truncated, checked_at) VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (project_id) DO UPDATE SET state = EXCLUDED.state, detail = EXCLUDED.detail,
       alerts = CASE WHEN EXCLUDED.state = 'ok' THEN EXCLUDED.alerts ELSE forge_alert_state.alerts END,
       truncated = EXCLUDED.truncated, checked_at = EXCLUDED.checked_at`,
    [projectId, read.state, read.detail?.slice(0, 300) ?? null, count, read.truncated, now])
}

/** Durée au plus d'une passe : les projets restants passent à la suivante. */
export const ALERTS_PASS_BUDGET_MS = 60_000

/** Passe périodique (planification des projets) : 10 projets dus au plus, 60 s au plus ; ne lève jamais. */
export async function forgeAlertsPass(db: Queryable, now = new Date(), read = readForgeAlerts, budgetMs = ALERTS_PASS_BUDGET_MS): Promise<{ projects: number, alerts: number, errors: number }> {
  const end = Date.now() + budgetMs
  const out = { projects: 0, alerts: 0, errors: 0 }
  const due = await db.query<{ id: string, forge_id: string, repo: string }>(
    `SELECT p.id::text, p.forge_id::text, p.repo_full_name AS repo
       FROM projects p LEFT JOIN forge_alert_state s ON s.project_id = p.id
      WHERE p.archived_at IS NULL AND p.suspended_at IS NULL AND p.forge_id IS NOT NULL AND p.repo_full_name IS NOT NULL
        AND (s.checked_at IS NULL OR s.checked_at <= $1::timestamptz - ${ALERTS_EVERY})
      ORDER BY s.checked_at NULLS FIRST, p.created_at LIMIT ${ALERT_PROJECTS_PER_PASS}`, [now.toISOString()])
  const accesses = new Map<string, ForgeAccess | null>()
  for (const p of due.rows) {
    if (Date.now() > end) break
    try {
      if (!accesses.has(p.forge_id)) {
        const forge = await getForge(db, p.forge_id)
        accesses.set(p.forge_id, forge ? await forgeAccess(db, forge).catch(() => null) : null)
      }
      const access = accesses.get(p.forge_id)
      const r = access ? await read(access, p.repo) : { state: 'error' as const, detail: 'E_FORGE_ACCESS', alerts: [], truncated: false }
      await storeForgeAlerts(db, p.id, r, now)
      out.projects++
      out.alerts += r.alerts.length
      if (r.state === 'error') out.errors++
    }
    catch (err) {
      out.errors++
      console.error('[forge-alerts] project', p.id, (err as Error)?.message)
    }
  }
  return out
}

/** Une alerte est vue par Scanoria quand un résultat non corrigé du projet (ou de l'analyse) cite l'un de ses identifiants. */
const SEEN_SQL = (findingScope: string) => `EXISTS (SELECT 1 FROM findings f WHERE ${findingScope}
  AND EXISTS (SELECT 1 FROM unnest(f.vuln_ids) v WHERE upper(v) = ANY (SELECT upper(x) FROM unnest(a.ids) x)))`

/**
 * G15 : trou « forge-only » d'une analyse de la branche principale (hors PR) :
 * alertes ouvertes de la forge qu'aucun résultat de l'analyse ne cite. Rien
 * si la dernière lecture des alertes n'a pas réussi. Ne lève pas.
 */
export async function recordForgeAlertCoverage(db: Queryable, args: { scanId: string }): Promise<number> {
  const s = await db.query<{ project_id: string }>(
    `SELECT s.project_id::text FROM scans s JOIN projects p ON p.id = s.project_id JOIN forge_alert_state st ON st.project_id = p.id
      WHERE s.id = $1 AND s.pull_request IS NULL AND p.default_branch IS NOT NULL AND s.ref = p.default_branch AND st.state = 'ok'`, [args.scanId])
  if (!s.rows[0]) {
    await mergeCoverageGaps(db, args.scanId, [], ['forge-only'])
    return 0
  }
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const r = await db.query<{ source: AlertSource, id: string, package: string }>(
    `SELECT a.source, a.ids[1] AS id, a.package FROM forge_alerts a
      WHERE a.project_id = $1
        AND NOT ${SEEN_SQL(`f.id IN (SELECT sf.finding_id FROM scan_findings sf WHERE sf.scan_id = $2)`)}
      ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, a.package, a.alert_key`,
    [s.rows[0].project_id, args.scanId])
  const gaps = r.rows.length
    ? [{ kind: 'forge-only' as const, count: r.rows.length, source: r.rows[0]!.source, sample: r.rows.slice(0, 5).map(x => `${x.id} (${x.package})`.slice(0, 200)) }]
    : []
  await mergeCoverageGaps(db, args.scanId, gaps, ['forge-only'])
  return r.rows.length
}

export interface ProjectForgeAlerts {
  state: AlertState | null
  detail: string | null
  checked_at: string | null
  truncated: boolean
  forge: 'forgejo' | 'github' | 'gitlab' | null
  alerts: (Omit<ForgeAlert, 'source'> & { source: AlertSource, seen: boolean })[]
}

/** Vue du projet : état de la dernière lecture et alertes, vues ou non par Scanoria (résultats non corrigés). */
export async function projectForgeAlerts(db: Queryable, projectId: string): Promise<ProjectForgeAlerts> {
  const st = await db.query<{ state: AlertState, detail: string | null, checked_at: Date, truncated: boolean, forge: ProjectForgeAlerts['forge'] }>(
    `SELECT s.state, s.detail, s.checked_at, s.truncated, f.kind AS forge FROM projects p
       LEFT JOIN forge_alert_state s ON s.project_id = p.id LEFT JOIN forges f ON f.id = p.forge_id WHERE p.id = $1`, [projectId])
  const row = st.rows[0]
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const alerts = await db.query<ProjectForgeAlerts['alerts'][number] & { created_on: Date | null }>(
    `SELECT a.source, a.alert_key AS key, a.ids, a.ecosystem, a.package, a.manifest, a.severity, a.summary, a.url, a.created_on,
            ${SEEN_SQL(`f.project_id = a.project_id AND f.status <> 'fixed'`)} AS seen
       FROM forge_alerts a WHERE a.project_id = $1
      ORDER BY seen, CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, a.package, a.alert_key
      LIMIT 500`, [projectId])
  return {
    state: row?.state ?? null,
    detail: row?.detail ?? null,
    checked_at: row?.checked_at ? row.checked_at.toISOString().replace(/\.\d{3}Z$/, 'Z') : null,
    truncated: row?.truncated ?? false,
    forge: row?.forge ?? null,
    alerts: alerts.rows.map(a => ({ ...a, created_on: a.created_on ? a.created_on.toISOString().replace(/\.\d{3}Z$/, 'Z') : null })),
  }
}
