// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H8 (0.9, chantier C), remédiation automatique par Renovate CE.
// 1. Choix des dépendances : résultats SCA du projet encore ouverts, avec une
//    version corrigée connue ; une ligne par paquet, priorisée par H3 :
//    paquet malveillant > KEV > EPSS > gravité.
// 2. Analyse « remediation » (déclencheur dédié, priorité basse) : plan réduit
//    au module renovate ; la tâche du runner porte le bloc « remediation »
//    (plateforme, API, dépôt, branche, jeton de forge du projet, hôtes et
//    registres joignables, paquets). Le runner construit lui-même la
//    configuration de Renovate (scanoria/forgenet.py) : aucune option libre.
// 3. Retour : chaque PR rapportée par Renovate devient une ligne remediations
//    (source renovate, état open, une seule par dépendance ouverte), et est
//    analysée avec le profil des PR du projet (G9). Rien n'est jamais fusionné.
// Une analyse de remédiation n'ingère rien, ne rend aucun verdict et ne
// publie aucun statut. Sans module renovate sain, ou sans forge, rien ne se
// passe ; hors ligne, le module échoue et le signale, rien d'autre ne change.

import { notifyRemediationOpened } from './notify'
import type { Queryable } from '../utils/db'
import { compareVersions, type InstalledModule } from '../utils/catalog'
import { readOutput } from '../findings/ingest'
import { resolveOptions } from '#shared/module-options'
import { GateRules } from '#shared/analysis'
import { REMEDIATION_DATASOURCES, remediationJob, type RemediationJob } from '../scans/contract'
import { planTimeout, type PlanCatalogEntry, type ScanPlan } from '../scans/plan'
import { githubApiBase } from '../forges/github'
import { gitlabApiBase } from '../forges/gitlab'
import type { ForgeAccess } from '../forges/types'
import { forgeAccess, getForge } from '../forges/index'
import { projectForge } from '../forges/context'
import type { PullRequestRef } from '../forges/pr-types'
import { MAX_OPEN_PRS, recordDependabotPrs, withoutDependabotPrs } from './forge-bots'

export const REMEDIATION_TRIGGER = 'remediation'
export const RENOVATE_MODULE = 'renovate'
/** Sous les analyses planifiées (10) : jamais devant une analyse du code. */
export const REMEDIATION_PRIORITY = 8
export const REMEDIATION_REF_PREFIX = 'remediation:'
export const MAX_PACKAGES = 50
/** H5 : au-dessus de cette priorité (paquet malveillant, KEV), la correction n'attend pas la quarantaine. */
export const URGENT_PRIORITY = 90

type Datasource = (typeof REMEDIATION_DATASOURCES)[number]

/** Écosystème OSV (findings.package.ecosystem) → source de données Renovate. */
export const ECOSYSTEM_DATASOURCE: Record<string, Datasource> = {
  'npm': 'npm', 'PyPI': 'pypi', 'Go': 'go', 'Maven': 'maven', 'crates.io': 'crate', 'NuGet': 'nuget', 'Packagist': 'packagist',
}
const DATASOURCE_ECOSYSTEM = Object.fromEntries(Object.entries(ECOSYSTEM_DATASOURCE).map(([e, d]) => [d, e])) as Record<Datasource, string>

/** Registres publics par défaut (hôtes joignables en 443) ; remplacés par un registre interne déclaré. */
export const PUBLIC_HOSTS: Record<Datasource, string[]> = {
  npm: ['registry.npmjs.org'],
  pypi: ['pypi.org', 'files.pythonhosted.org'],
  go: ['proxy.golang.org', 'sum.golang.org'],
  maven: ['repo.maven.apache.org'],
  crate: ['index.crates.io', 'static.crates.io'],
  nuget: ['api.nuget.org'],
  packagist: ['repo.packagist.org'],
}

const NAME_RE = /^[A-Za-z0-9@][A-Za-z0-9@._/:+-]*$/
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9.+_-]*$/

export interface VulnerablePackage {
  ecosystem: string
  datasource: Datasource
  name: string
  from: string | null
  fixed: string
  vuln_ids: string[]
  kev: boolean
  epss: number | null
  malicious: boolean
  severity: string
  priority: number
}

const SEVERITY_SCORE: Record<string, number> = { critical: 60, high: 50, medium: 30, low: 10, info: 0 }

/** H3 : priorité 0–100 d'une dépendance vulnérable. */
export function remediationPriority(p: { malicious: boolean, kev: boolean, epss: number | null, severity: string }): number {
  if (p.malicious) return 100
  if (p.kev) return 90
  if (p.epss !== null && p.epss >= 0.1) return Math.min(89, 70 + Math.round(p.epss * 19))
  return SEVERITY_SCORE[p.severity] ?? 0
}

/** Plus petite version corrigée supérieure ou égale à la version actuelle (sinon la plus petite). */
export function fixedVersion(fixed: string[], current: string | null): string | null {
  const ok = fixed.filter(v => typeof v === 'string' && v.length <= 64 && VERSION_RE.test(v)).sort(compareVersions)
  if (!ok.length) return null
  // Jamais de rétrogradation : sans version corrigée au moins égale à l'actuelle, rien à proposer.
  return current ? ok.find(v => compareVersions(v, current) > 0) ?? null : ok[0]!
}

interface FindingPkgRow {
  package: { ecosystem?: unknown, name?: unknown, version?: unknown, fixed?: unknown } | null
  vuln_ids: string[]
  severity: string
  malicious: boolean
  kev: boolean
  epss: number | null
}

/** Regroupe les résultats SCA par paquet ; une version corrigée commune (la plus haute des correctifs nécessaires). */
export function groupPackages(rows: FindingPkgRow[]): VulnerablePackage[] {
  const by = new Map<string, VulnerablePackage>()
  for (const r of rows) {
    const eco = typeof r.package?.ecosystem === 'string' ? r.package.ecosystem : null
    const name = typeof r.package?.name === 'string' ? r.package.name : null
    const ds = eco ? ECOSYSTEM_DATASOURCE[eco] : undefined
    if (!eco || !ds || !name || name.length > 214 || !NAME_RE.test(name)) continue
    const from = typeof r.package?.version === 'string' && VERSION_RE.test(r.package.version) && r.package.version.length <= 64 ? r.package.version : null
    const fixed = fixedVersion(Array.isArray(r.package?.fixed) ? r.package.fixed as string[] : [], from)
    if (!fixed) continue
    const key = `${ds}\u0000${name}`
    const cur = by.get(key)
    const merged: VulnerablePackage = cur
      ? {
          ...cur,
          fixed: compareVersions(fixed, cur.fixed) > 0 ? fixed : cur.fixed,
          vuln_ids: [...new Set([...cur.vuln_ids, ...r.vuln_ids])].slice(0, 20),
          kev: cur.kev || r.kev,
          epss: Math.max(cur.epss ?? -1, r.epss ?? -1) < 0 ? null : Math.max(cur.epss ?? 0, r.epss ?? 0),
          malicious: cur.malicious || r.malicious,
          severity: (SEVERITY_SCORE[r.severity] ?? 0) > (SEVERITY_SCORE[cur.severity] ?? 0) ? r.severity : cur.severity,
        }
      : { ecosystem: eco, datasource: ds, name, from, fixed, vuln_ids: r.vuln_ids.slice(0, 20), kev: r.kev, epss: r.epss, malicious: r.malicious, severity: r.severity, priority: 0 }
    merged.priority = remediationPriority(merged)
    by.set(key, merged)
  }
  return [...by.values()].sort((a, b) => b.priority - a.priority || a.datasource.localeCompare(b.datasource) || a.name.localeCompare(b.name)).slice(0, MAX_PACKAGES)
}

export async function vulnerablePackages(db: Queryable, projectId: string): Promise<VulnerablePackage[]> {
  const r = await db.query<FindingPkgRow>(
    `SELECT f.package, f.vuln_ids, f.severity, f.malicious, intel.kev, intel.epss
       FROM findings f
       LEFT JOIN LATERAL (
         SELECT max(vi.epss)::float8 AS epss, COALESCE(bool_or(vi.kev), false) AS kev
           FROM vuln_intel vi WHERE vi.vuln_id = ANY (ARRAY(SELECT upper(v) FROM unnest(f.vuln_ids) AS v))
       ) intel ON true
      WHERE f.project_id = $1 AND f.category = 'sca' AND f.package IS NOT NULL
        AND f.status NOT IN ('fixed', 'false-positive') AND f.origin = 'module'
      LIMIT 2000`, [projectId])
  return groupPackages(r.rows)
}

/** Registres internes déclarés dans les paramètres du module (G3) : « type=https://… ». */
export function parseRegistries(values: unknown): { datasource: Datasource, url: string }[] {
  const out: { datasource: Datasource, url: string }[] = []
  for (const v of Array.isArray(values) ? values.slice(0, 10) : []) {
    if (typeof v !== 'string') continue
    const i = v.indexOf('=')
    const ds = v.slice(0, i) as Datasource
    const url = v.slice(i + 1)
    if (i < 1 || !(REMEDIATION_DATASOURCES as readonly string[]).includes(ds)) continue
    if (!/^https:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~/-]*)?$/.test(url)) continue
    out.push({ datasource: ds, url })
  }
  return out
}

/** Barres obliques finales retirées, sans expression régulière (aucun retour arrière). */
export function trimSlashes(url: string): string {
  let end = url.length
  while (end > 0 && url[end - 1] === '/') end--
  return url.slice(0, end)
}

/** Adresse de l'API de la forge pour Renovate, et hôte de clonage. */
export function platformEndpoint(access: Pick<ForgeAccess, 'kind' | 'base_url'>): { endpoint: string, cloneHost: string } {
  const base = trimSlashes(access.base_url)
  const endpoint = access.kind === 'forgejo' ? `${base}/api/v1` : access.kind === 'gitlab' ? gitlabApiBase(base) : githubApiBase(base)
  return { endpoint: `${trimSlashes(endpoint)}/`, cloneHost: new URL(base).hostname.toLowerCase() }
}

/** Bloc « remediation » de la tâche du runner (contrat de scan-job.schema.json). */
export function buildRemediationJob(input: {
  access: Pick<ForgeAccess, 'kind' | 'base_url'> & { token: string }
  repository: string
  baseBranch: string
  packages: VulnerablePackage[]
  options: Record<string, unknown>
  /** H5 : âge minimal d'une version proposée (jours, 0 = aucun), hors dépendances urgentes. */
  minReleaseAgeDays?: number
}): RemediationJob | null {
  if (!input.packages.length) return null
  const { endpoint, cloneHost } = platformEndpoint(input.access)
  const registries = parseRegistries(input.options.registries)
  const declared = new Set(registries.map(r => r.datasource))
  const apiHost = new URL(endpoint).hostname.toLowerCase()
  const hosts: string[] = []
  const add = (h: string) => {
    if (h !== apiHost && !hosts.includes(h)) hosts.push(h)
  }
  add(cloneHost)
  for (const ds of [...new Set(input.packages.map(p => p.datasource))].sort((a, b) => a.localeCompare(b))) {
    if (!declared.has(ds)) PUBLIC_HOSTS[ds].forEach(add)
  }
  const maxPrs = typeof input.options.max_prs === 'number' ? input.options.max_prs : undefined
  const job = {
    platform: input.access.kind,
    endpoint,
    repository: input.repository,
    base_branch: input.baseBranch,
    token: input.access.token,
    hosts: hosts.slice(0, 16),
    ...(registries.length ? { registries } : {}),
    packages: input.packages.map(p => ({ datasource: p.datasource, name: p.name, fixed: p.fixed, priority: p.priority })),
    ...(maxPrs ? { max_prs: maxPrs } : {}),
    ...(input.minReleaseAgeDays ? { min_release_age_days: input.minReleaseAgeDays } : {}),
  }
  const parsed = remediationJob.safeParse(job)
  return parsed.success ? parsed.data : null
}

/** Module renovate utilisable : installé, sain, actif, et connu de l'index (catégorie system, réseau forge). */
export function renovateModule(installed: InstalledModule[], catalog: Map<string, PlanCatalogEntry>): { module: InstalledModule, entry: PlanCatalogEntry } | null {
  const m = installed.find(x => x.id === RENOVATE_MODULE)
  if (!m || m.type !== 'scanner' || m.status !== 'healthy' || !m.enabled) return null
  const entry = catalog.get(`${m.id}@${m.version}`)
  if (!entry?.scan || !entry.categories.includes('system') || !entry.image) return null
  return { module: m, entry }
}

/** Plan d'une analyse de remédiation : le seul module renovate, aucune catégorie couverte. */
export function remediationPlan(input: { entry: PlanCatalogEntry, module: InstalledModule, ref: string, commit: string | null, profile: ScanPlan['profile'], gate: ScanPlan['gate'] }): ScanPlan {
  const e = input.entry
  const digest = /@(sha256:[0-9a-f]{64})$/.exec(e.image ?? '')?.[1] ?? null
  const mod = {
    id: e.id,
    version: e.version,
    image: e.image,
    image_digest: digest,
    categories: e.categories,
    options: resolveOptions(e.options, input.module.options).values,
    feeds: [],
    timeout_s: e.scan!.timeout_s,
    history: 'shallow' as const,
    outputs: e.outputs,
    reason: 'included' as const,
  }
  return {
    version: 1,
    created_at: new Date().toISOString(),
    source: { kind: 'git', ref: input.ref, commit: input.commit, history: 'shallow' },
    profile: input.profile,
    gate: input.gate,
    modules: [mod],
    gaps: [],
    timeout_s: planTimeout([mod]),
  }
}

export async function isRemediationScan(db: Queryable, scanId: string): Promise<boolean> {
  const r = await db.query<{ trigger: string }>('SELECT trigger FROM scans WHERE id = $1', [scanId])
  return r.rows[0]?.trigger === REMEDIATION_TRIGGER
}

export interface RenovatePr {
  number: number
  branch: string
  title: string | null
  upgrades: { datasource: string | null, name: string, from: string | null, to: string | null, package_file: string | null }[]
}

/** PR rapportées par le module (SARIF « renovate/pull-request »), revalidées. */
export function renovatePrs(doc: unknown): RenovatePr[] {
  const runs = (doc as { runs?: unknown })?.runs
  const out: RenovatePr[] = []
  for (const run of Array.isArray(runs) ? runs.slice(0, 4) : []) {
    const results = (run as { results?: unknown })?.results
    for (const res of Array.isArray(results) ? results.slice(0, 200) : []) {
      const r = res as { ruleId?: unknown, properties?: Record<string, unknown> }
      if (r?.ruleId !== 'renovate/pull-request') continue
      const p = r.properties ?? {}
      const number = p.pr_number
      const branch = p.branch
      if (typeof number !== 'number' || !Number.isInteger(number) || number < 1 || number > 1e9) continue
      if (typeof branch !== 'string' || !/^[A-Za-z0-9._/-]{1,200}$/.test(branch) || !branch.startsWith('scanoria/renovate-')) continue
      const ups = Array.isArray(p.upgrades) ? p.upgrades.slice(0, 20) : []
      const s = (v: unknown, n: number) => (typeof v === 'string' && v.length <= n ? v : null)
      out.push({
        number,
        branch,
        title: s(p.pr_title, 300),
        upgrades: ups.map((u: Record<string, unknown>) => ({
          datasource: s(u?.datasource, 40), name: s(u?.name, 214) ?? '', from: s(u?.from, 64), to: s(u?.to, 64), package_file: s(u?.package_file, 1024),
        })).filter(u => u.name),
      })
      if (out.length >= 200) return out
    }
  }
  return out
}

/**
 * Sortie du module renovate : chaque PR devient (ou reste) une remédiation
 * « open ». Renvoie le nombre de PR, et la liste des PR à analyser.
 */
export async function recordRenovateModule(db: Queryable, input: { scanId: string, resultDir: string, outputs: Record<string, string> }): Promise<{ count: number, opened: { remediationId: string, number: number }[] }> {
  const s = await db.query<{ project_id: string }>(`SELECT project_id::text FROM scans WHERE id = $1 AND trigger = 'remediation'`, [input.scanId])
  const projectId = s.rows[0]?.project_id
  if (!projectId) throw new Error('not a remediation scan')
  const rel = input.outputs.sarif
  if (!rel) throw new Error('no SARIF output')
  const { doc, error } = await readOutput(input.resultDir, rel)
  if (error) throw new Error(`output sarif: ${error.code}`)
  const prs = renovatePrs(doc)
  const pkgs = await vulnerablePackages(db, projectId)
  const opened: { remediationId: string, number: number }[] = []
  for (const pr of prs) {
    const up = pr.upgrades.find(u => pkgs.some(p => p.name === u.name)) ?? pr.upgrades[0]
    if (!up) continue
    const vp = pkgs.find(p => p.name === up.name && (!up.datasource || p.datasource === up.datasource))
    const ecosystem = vp?.ecosystem ?? (up.datasource && DATASOURCE_ECOSYSTEM[up.datasource as Datasource]) ?? null
    if (!ecosystem) continue
    const pkg = {
      ecosystem, name: up.name, from: up.from, to: up.to,
      vuln_ids: vp?.vuln_ids ?? [], kev: vp?.kev ?? false, epss: vp?.epss ?? null,
      priority: vp?.priority ?? 0, upgrades: pr.upgrades, title: pr.title,
    }
    // Une seule remédiation ouverte par dépendance (index remediations_renovate_open) ;
    // une PR déjà connue est mise à jour en place.
    const r = await db.query<{ id: string, inserted: boolean }>(
      `INSERT INTO remediations (project_id, source, state, package, branch, pr_external_id, source_scan_id)
       VALUES ($1, 'renovate', 'open', $2, $3, $4, $5)
       ON CONFLICT (project_id, pr_external_id) WHERE pr_external_id IS NOT NULL
       DO UPDATE SET package = EXCLUDED.package, branch = EXCLUDED.branch, source_scan_id = EXCLUDED.source_scan_id,
                     state = CASE WHEN remediations.state IN ('merged', 'closed') THEN remediations.state ELSE 'open' END, updated_at = now()
       RETURNING id::text, (xmax = 0) AS inserted`,
      [projectId, JSON.stringify(pkg), pr.branch, String(pr.number), input.scanId])
      .catch(async (e: unknown) => {
        // Autre PR ouverte pour la même dépendance : la précédente reste la remédiation suivie.
        if ((e as { code?: string })?.code === '23505') return { rows: [] as { id: string, inserted: boolean }[] }
        throw e
      })
    if (r.rows[0]) {
      opened.push({ remediationId: r.rows[0].id, number: pr.number })
      // F10 (contrat 43) : une seule notification par remédiation, même si la PR est mise à jour.
      await notifyRemediationOpened(db, r.rows[0].id)
    }
  }
  return { count: prs.length, opened }
}

/** Fin d'une analyse de remédiation : ni verdict, ni statut, ni IA. */
export async function concludeRemediation(db: Queryable, scanId: string, outcome: { status: 'done' | 'error', error: unknown }): Promise<void> {
  await db.query(
    `UPDATE scans SET status = $2, verdict = NULL, verdict_details = NULL, error = $3, finished_at = now()
      WHERE id = $1 AND status = 'ingesting'`,
    [scanId, outcome.status, outcome.error ? JSON.stringify(outcome.error) : null])
}

/** Forge, dépôt, branche par défaut et jeton d'un projet ; null si le projet n'a pas de forge utilisable. */
export async function projectRemediationAccess(db: Queryable, projectId: string): Promise<{ access: ForgeAccess & { token: string }, repository: string, baseBranch: string } | null> {
  const r = await db.query<{ forge_id: string | null, repo_full_name: string | null, default_branch: string | null, archived_at: unknown, suspended_at: unknown }>(
    `SELECT forge_id::text, repo_full_name, default_branch, archived_at, suspended_at FROM projects WHERE id = $1`, [projectId])
  const p = r.rows[0]
  if (!p?.forge_id || !p.repo_full_name || !p.default_branch || p.archived_at || p.suspended_at) return null
  const forge = await getForge(db, p.forge_id)
  if (!forge) return null
  const access = await forgeAccess(db, forge)
  if (!access.token) return null
  return { access: { ...access, token: access.token }, repository: p.repo_full_name, baseBranch: p.default_branch }
}

/**
 * Met en file une exécution de Renovate pour un projet (quotidienne, ou à la
 * demande). Null : module absent ou malade, aucune forge, rien de vulnérable,
 * ou une exécution déjà en file ou en cours.
 */
export async function enqueueRemediation(db: Queryable, input: {
  projectId: string
  installed: InstalledModule[]
  catalog: Map<string, PlanCatalogEntry>
  /** Tests : PR ouvertes du dépôt (par défaut, lues dans la forge du projet). */
  openPullRequests?: (db: Queryable, projectId: string) => Promise<{ kind: ForgeAccess['kind'], prs: PullRequestRef[] }>
}): Promise<string | null> {
  const mod = renovateModule(input.installed, input.catalog)
  if (!mod) return null
  const busy = await db.query(
    `SELECT 1 FROM scans WHERE project_id = $1 AND trigger = 'remediation' AND status IN ('queued', 'dispatched', 'running', 'ingesting') LIMIT 1`, [input.projectId])
  if (busy.rowCount) return null
  if (!(await projectRemediationAccess(db, input.projectId))) return null
  const pkgs = await vulnerablePackages(db, input.projectId)
  if (!pkgs.length) return null
  // Aucune PR en double : les PR Dependabot ouvertes qui corrigent déjà une dépendance sont rattachées.
  const open = await (input.openPullRequests ?? projectOpenPullRequests)(db, input.projectId).catch(() => null)
  if (open) await recordDependabotPrs(db, input.projectId, pkgs, open, m => console.error(`[remediation] ${m}`))
  if (!(await withoutDependabotPrs(db, input.projectId, pkgs)).length) return null
  const p = await db.query<{ default_branch: string, profile_id: string, gate_id: string, pslug: string, gslug: string, rules: unknown }>(
    `SELECT p.default_branch, p.profile_id::text, p.gate_id::text, pf.slug AS pslug, g.slug AS gslug, g.rules
       FROM projects p JOIN profiles pf ON pf.id = p.profile_id JOIN gates g ON g.id = p.gate_id WHERE p.id = $1`, [input.projectId])
  const row = p.rows[0]
  if (!row) return null
  const plan = remediationPlan({
    entry: mod.entry, module: mod.module, ref: row.default_branch, commit: null,
    profile: { id: row.profile_id, slug: row.pslug, categories: [], include_modules: [RENOVATE_MODULE], exclude_modules: [] },
    gate: { id: row.gate_id, slug: row.gslug, rules: row.rules as ScanPlan['gate']['rules'] },
  })
  const ins = await db.query<{ id: string }>(
    `INSERT INTO scans (project_id, number, trigger, priority, ref, profile_id, gate_id, plan)
     VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM scans WHERE project_id = $1), 'remediation', $2, $3, $4, $5, $6)
     RETURNING id::text`,
    [input.projectId, REMEDIATION_PRIORITY, (REMEDIATION_REF_PREFIX + row.default_branch).slice(0, 255), row.profile_id, row.gate_id, JSON.stringify(plan)])
  return ins.rows[0]!.id
}

/** Bloc « remediation » d'une analyse en cours de dépôt (worker) ; null = la tâche ne peut pas partir. */
export async function remediationJobFor(db: Queryable, scan: { id: string, project_id: string }, options: Record<string, unknown>): Promise<RemediationJob | null> {
  const acc = await projectRemediationAccess(db, scan.project_id)
  if (!acc) return null
  const packages = await withoutDependabotPrs(db, scan.project_id, await vulnerablePackages(db, scan.project_id))
  return buildRemediationJob({ access: acc.access, repository: acc.repository, baseBranch: acc.baseBranch, packages, options, minReleaseAgeDays: await quarantineDays(db, scan.project_id) })
}

/** PR ouvertes du dépôt du projet (lecture seule) ; GitHub seulement, seule forge où Dependabot existe. */
export async function projectOpenPullRequests(db: Queryable, projectId: string): Promise<{ kind: ForgeAccess['kind'], prs: PullRequestRef[] } | null> {
  const ctx = await projectForge(db, projectId)
  if (!ctx || ctx.forge.kind !== 'github') return null
  return { kind: ctx.forge.kind, prs: await ctx.publisher.openPullRequests(ctx.repo, MAX_OPEN_PRS) }
}

/** H5 : durée de quarantaine du quality gate du projet (jours, 0 à 365 ; 0 = aucune). */
export async function quarantineDays(db: Queryable, projectId: string): Promise<number> {
  const r = await db.query<{ rules: unknown }>(
    `SELECT g.rules FROM projects p JOIN gates g ON g.id = p.gate_id WHERE p.id = $1`, [projectId])
  if (!r.rows[0]) return 0
  // Règle absente (gate antérieur à H5) ou gate illisible : le défaut du schéma (7 jours), jamais moins sûr.
  const rules = GateRules.safeParse(r.rows[0].rules ?? {})
  return (rules.success ? rules.data : GateRules.parse({})).quarantine_days
}
