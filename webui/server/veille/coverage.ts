// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W20) : couverture de veille. Pour chaque composant des derniers SBOM,
// les sources qui savent le rapprocher d'un avis (OSV, Trivy, Grype : scanner
// installé et actif, base utilisable ; 1.3.3 : NVD par CPE, base utilisable) ; un composant qu'aucune source ne
// couvre (écosystème absent, type inconnu, binaire sans paquet) est signalé,
// jamais compté comme sain (G15). La même mesure est ajoutée à la couverture
// de chaque analyse qui produit un SBOM (trou « watch-uncovered »).
// 1.3.6 (W19) : une base plus vieille que son seuil (âge maximal du manifeste,
// sinon 7 jours, comme G16) ne couvre plus rien.

import type { Queryable } from '../utils/db'
import { getConfig } from '../utils/config'
import { latestModules, readCatalogIndex, readModulesState, type CatalogIndex, type FeedStatus, type InstalledModule } from '../utils/catalog'
import { mergeCoverageGaps } from '../findings/coverage'
import { latestSbomScans } from '../scans/recorrelate'
import { CPE_TYPE, SOURCE_MODULES, WATCH_SOURCES, WATCH_FEEDS, WATCH_FEEDS_UNKNOWN, coveringSources, feedAgeDays, feedFresh, sourceTypes, type WatchSource } from '#shared/veille'
import { FEED_ALERT_DAYS } from '#shared/analysis'

/** Défauts d'osv-db des versions précédentes (même règle que le helper, feeds.py : ecosystems_of). */
const OLD_DEFAULT_ECOSYSTEMS = [['npm', 'PyPI', 'Go', 'Maven', 'crates.io', 'NuGet', 'RubyGems', 'Packagist']]
const MAX_UNCOVERED = 200
const MAX_PROJECTS = 50

/** Type de couverture d'un composant : son écosystème, ou CPE_TYPE pour un « generic » à CPE et version (W3). */
export function coverageTypeSql(alias = ''): string {
  const a = alias ? `${alias}.` : ''
  return `(CASE WHEN lower(${a}ecosystem) = 'generic' AND cardinality(${a}cpes) > 0 AND ${a}version IS NOT NULL
      THEN '${CPE_TYPE}' ELSE lower(${a}ecosystem) END)`
}

export interface WatchSourceView {
  id: WatchSource
  /** Scanner qui lit la base ; null : rapprochement fait par la console (NVD). */
  scanner: string | null
  feed: string
  scanner_active: boolean
  feed_status: FeedStatus['status'] | null
  updated_at: string | null
  /** 1.3.6 (W19) : âge de la base, seuil (âge maximal du manifeste, sinon 7 jours) et fraîcheur. */
  age_days: number | null
  max_age_days: number
  fresh: boolean
  /** Scanner actif et base utilisable et à jour (1.3.6 : une base plus vieille que son seuil ne couvre plus rien). */
  active: boolean
  types: string[]
}

export interface VeilleCoverage {
  generated_at: string
  sources: WatchSourceView[]
  totals: { components: number, covered: number, uncovered: number }
  ecosystems: { type: string, components: number, projects: number, sources: WatchSource[] }[]
  uncovered: { total: number, items: { purl: string, ecosystem: string, name: string, version: string | null, projects: { id: string, name: string }[] }[] }
  projects: { id: string, slug: string, name: string, components: number, uncovered: number }[]
}

export interface CoverageContext { installed: InstalledModule[], feeds: FeedStatus[], index: CatalogIndex | null }

/** Écosystèmes OSV téléchargés : options du module osv-db, sinon le défaut de son manifeste. */
export function osvEcosystems(ctx: CoverageContext): string[] {
  const installed = ctx.installed.find(m => m.id === 'osv-db')
  const entry = latestModules(ctx.index).get('osv-db')
  const props = (entry?.options as { properties?: { ecosystems?: { default?: unknown } } } | null | undefined)?.properties
  const def = Array.isArray(props?.ecosystems?.default) ? (props!.ecosystems!.default as unknown[]).filter((x): x is string => typeof x === 'string') : []
  const given = installed?.options?.ecosystems
  const list = Array.isArray(given) ? given.filter((x): x is string => typeof x === 'string') : null
  if (!list || OLD_DEFAULT_ECOSYSTEMS.some(o => o.length === list.length && o.every((e, i) => e === list[i]))) return def
  return list
}

/** Sources de veille et types de purl couverts par chacune. */
export function watchSources(ctx: CoverageContext, now = Date.now()): { views: WatchSourceView[], types: Map<WatchSource, Set<string>> } {
  const views: WatchSourceView[] = WATCH_SOURCES.map((id) => {
    const { scanner, feed } = SOURCE_MODULES[id]
    const s = scanner ? ctx.installed.find(m => m.id === scanner) : null
    const f = ctx.feeds.find(x => x.id === feed) ?? null
    const scannerActive = scanner === null || (!!s && s.enabled && s.status === 'healthy')
    const fresh = feedFresh(f, now)
    const active = scannerActive && (f?.status === 'ok' || f?.status === 'stale') && fresh
    return {
      id, scanner, feed, scanner_active: scannerActive, feed_status: f?.status ?? null, updated_at: f?.updated_at ?? null,
      age_days: feedAgeDays(f?.updated_at, now), max_age_days: f?.max_age_days ?? FEED_ALERT_DAYS, fresh, active, types: [],
    }
  })
  const types = sourceTypes(views.filter(v => v.active).map(v => v.id), osvEcosystems(ctx))
  for (const v of views) v.types = [...(types.get(v.id) ?? [])].sort((a, b) => a.localeCompare(b, 'en'))
  return { views, types }
}

/** Types de purl couverts par au moins une source. */
function coveredTypes(types: Map<WatchSource, Set<string>>): string[] {
  return [...new Set([...types.values()].flatMap(s => [...s]))].sort((a, b) => a.localeCompare(b, 'en'))
}

export async function veilleCoverage(db: Queryable, ctx: CoverageContext): Promise<VeilleCoverage> {
  const { views, types } = watchSources(ctx)
  const covered = coveredTypes(types)
  const scanIds = (await latestSbomScans(db)).map(s => s.scan_id)
  const eco = await db.query<{ type: string, components: number, projects: number }>(
    `SELECT ${coverageTypeSql('c')} AS type, count(DISTINCT (c.name, c.version))::int AS components, count(DISTINCT c.project_id)::int AS projects
       FROM sbom_components c WHERE c.scan_id = ANY ($1::uuid[]) GROUP BY 1 ORDER BY 2 DESC, 1`, [scanIds])
  const ecosystems = eco.rows.map(e => ({ ...e, sources: coveringSources(e.type, types) }))
  const components = ecosystems.reduce((n, e) => n + e.components, 0)
  const uncoveredCount = ecosystems.filter(e => !e.sources.length).reduce((n, e) => n + e.components, 0)
  const un = await db.query<{ purl: string, ecosystem: string, name: string, version: string | null, projects: { id: string, name: string }[] }>(
    `SELECT min(c.purl) AS purl, ${coverageTypeSql('c')} AS ecosystem, c.name, c.version,
            json_agg(DISTINCT jsonb_build_object('id', p.id::text, 'name', p.name)) AS projects
       FROM sbom_components c JOIN projects p ON p.id = c.project_id
      WHERE c.scan_id = ANY ($1::uuid[]) AND ${coverageTypeSql('c')} <> ALL ($2::text[])
      GROUP BY 2, c.name, c.version
      ORDER BY count(DISTINCT c.project_id) DESC, 2, 3, 4 LIMIT ${MAX_UNCOVERED}`, [scanIds, covered])
  const proj = await db.query<VeilleCoverage['projects'][number]>(
    `SELECT p.id::text, p.slug, p.name, count(DISTINCT (c.ecosystem, c.name, c.version))::int AS components,
            count(DISTINCT (c.ecosystem, c.name, c.version)) FILTER (WHERE ${coverageTypeSql('c')} <> ALL ($2::text[]))::int AS uncovered
       FROM sbom_components c JOIN projects p ON p.id = c.project_id
      WHERE c.scan_id = ANY ($1::uuid[])
      GROUP BY p.id ORDER BY 5 DESC, p.name LIMIT ${MAX_PROJECTS}`, [scanIds, covered])
  return {
    generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    sources: views,
    totals: { components, covered: components - uncoveredCount, uncovered: uncoveredCount },
    ecosystems,
    uncovered: { total: uncoveredCount, items: un.rows.map(x => ({ ...x, projects: x.projects.slice(0, 10) })) },
    projects: proj.rows,
  }
}

/**
 * G15 : trou « watch-uncovered » d'une analyse : composants de son SBOM
 * qu'aucune source de veille ne couvre, par type, avec un échantillon. Rien
 * si l'analyse n'a pas de SBOM ou si tout est couvert. Ne lève pas.
 */
export async function recordWatchCoverage(db: Queryable, args: { scanId: string }, ctx?: CoverageContext): Promise<number> {
  // 1.3.6 (W19, G16) : bases de veille installées, figées une fois pour l'analyse
  // (un rejeu G11 juge leur âge comme à l'époque). Lues par le gate seulement
  // si une règle de veille est active. État illisible : instantané « inconnu »
  // (WATCH_FEEDS_UNKNOWN), que le gate traite comme des bases trop anciennes (G13).
  const snapshot = (feeds: unknown) => db.query('UPDATE scans SET watch_feeds = $2::jsonb WHERE id = $1 AND watch_feeds IS NULL',
    [args.scanId, JSON.stringify(feeds)])
  let c: CoverageContext
  try {
    c = ctx ?? await loadCoverageContext()
  }
  catch (e) {
    await snapshot([{ id: WATCH_FEEDS_UNKNOWN, updated_at: null, max_age_days: null }])
    throw e
  }
  await snapshot(watchFeedSnapshot(c.feeds))
  const covered = coveredTypes(watchSources(c).types)
  const r = await db.query<{ type: string, n: number, sample: string[] }>(
    `SELECT ${coverageTypeSql()} AS type, count(DISTINCT (name, version))::int AS n,
            (array_agg(DISTINCT name ORDER BY name))[1:5] AS sample
       FROM sbom_components WHERE scan_id = $1 AND ${coverageTypeSql()} <> ALL ($2::text[])
      GROUP BY 1 ORDER BY 2 DESC, 1`, [args.scanId, covered])
  const count = r.rows.reduce((n, x) => n + x.n, 0)
  const gaps = count
    ? [{ kind: 'watch-uncovered' as const, count, types: Object.fromEntries(r.rows.map(x => [x.type, x.n])), sample: r.rows.flatMap(x => x.sample.map(s => `${x.type}/${s}`)).slice(0, 5) }]
    : []
  await mergeCoverageGaps(db, args.scanId, gaps, ['watch-uncovered'])
  return count
}

/** W19 (G16) : instantané [{id, updated_at, max_age_days}] des bases de veille installées. */
export function watchFeedSnapshot(feeds: FeedStatus[]): Array<{ id: string, updated_at: string | null, max_age_days: number | null }> {
  const ids = new Set<string>(WATCH_FEEDS)
  return feeds.filter(f => ids.has(f.id))
    .map(f => ({ id: f.id, updated_at: f.updated_at ?? null, max_age_days: f.max_age_days ?? null }))
    .sort((a, b) => a.id.localeCompare(b.id))
}

export async function loadCoverageContext(): Promise<CoverageContext> {
  const cfg = getConfig()
  const [index, modules] = await Promise.all([readCatalogIndex(cfg.catalogIndexFile), readModulesState(cfg.modulesStateFile)])
  return { installed: modules.modules, feeds: modules.feeds, index }
}
