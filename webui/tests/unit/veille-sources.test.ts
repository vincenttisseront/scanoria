// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.6 (W19, docs/VEILLE.md) : liste des bases de veille (la même que les
// modules feed du dépôt, hors bases des scanners), âge et seuil de chaque
// base (même calcul que G16), vue « Sources » de la page Veille, couverture
// W20 refusée à une base plus vieille que son seuil, et option watch de
// l'export hors ligne (zod).

import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { parse as parseYaml } from 'yaml'
import { FEED_DEFAULT_MAX_AGE_DAYS, WATCH_FEEDS, feedAgeDays, feedFresh } from '#shared/veille'
import { FEED_ALERT_DAYS } from '#shared/analysis'
import { requestParamSchemas } from '#shared/schemas'
import { veilleSourcesOf, sourceIds } from '../../server/veille/sources'
import { watchSources, type CoverageContext } from '../../server/veille/coverage'
import type { CatalogIndex, FeedStatus, InstalledModule, ModulesState } from '../../server/utils/catalog'

const MODULES = resolve(__dirname, '../../../modules')
const NOW = Date.parse('2026-12-13T12:00:00Z')
const daysAgo = (d: number) => new Date(NOW - d * 86_400_000).toISOString()
const feed = (id: string, p: Partial<FeedStatus> = {}): FeedStatus => ({
  id, updated_at: daysAgo(1), size_mb: 1, status: 'ok', error: null, checked_at: daysAgo(0), ...p,
}) as FeedStatus
const installed = (id: string, p: Partial<InstalledModule> = {}): InstalledModule => ({ id, enabled: true, status: 'healthy', ...p }) as InstalledModule
const index = (ids: string[]): CatalogIndex => ({
  version: 1, generated_at: null, packs: [], rejected: 0,
  modules: ids.map(id => ({ id, name: `Base ${id}`, version: '1.0.0', type: 'feed', license: { spdx: 'CC0-1.0' } })),
}) as unknown as CatalogIndex

describe('liste des bases de veille', () => {
  it('reprend les modules feed du dépôt, hors bases des scanners (Trivy, Grype, modèles Nuclei)', () => {
    const scannerDbs = new Set(['trivy-db', 'grype-db', 'git-tree'])
    const feeds = readdirSync(MODULES).filter((d) => {
      try {
        const m = parseYaml(readFileSync(join(MODULES, d, 'module.yaml'), 'utf8')) as { type?: string, feed?: { format?: string } }
        return m.type === 'feed' && !scannerDbs.has(m.feed?.format ?? '')
      }
      catch {
        return false
      }
    })
    expect([...WATCH_FEEDS].sort((a, b) => a.localeCompare(b, 'en'))).toEqual(feeds.sort((a, b) => a.localeCompare(b, 'en')))
  })

  it('chaque base de veille déclare un âge maximal', () => {
    for (const id of WATCH_FEEDS) {
      const m = parseYaml(readFileSync(join(MODULES, id, 'module.yaml'), 'utf8')) as { feed?: { max_age_days?: number } }
      expect(m.feed?.max_age_days, id).toBeGreaterThanOrEqual(1)
    }
  })

  it('suit aussi les bases des scanners lues par la couverture, une fois chacune', () => {
    const ids = sourceIds()
    expect(ids.slice(0, WATCH_FEEDS.length)).toEqual([...WATCH_FEEDS])
    expect(ids.slice(WATCH_FEEDS.length)).toEqual(['trivy-db', 'grype-db'])
    expect(new Set(ids).size).toBe(ids.length)
  })
})

describe('âge et seuil d’une base', () => {
  it('âge en jours entiers, null sans date ou avec une date illisible, jamais négatif', () => {
    expect(feedAgeDays(daysAgo(3.9), NOW)).toBe(3)
    expect(feedAgeDays(null, NOW)).toBeNull()
    expect(feedAgeDays('pas une date', NOW)).toBeNull()
    expect(feedAgeDays(daysAgo(-2), NOW)).toBe(0)
  })

  it('à jour jusqu’au seuil du manifeste, sinon 7 jours, avec le même calcul que G16', () => {
    expect(FEED_DEFAULT_MAX_AGE_DAYS).toBe(FEED_ALERT_DAYS)
    expect(feedFresh({ updated_at: daysAgo(7) }, NOW)).toBe(true)
    expect(feedFresh({ updated_at: daysAgo(7.01) }, NOW)).toBe(false)
    expect(feedFresh({ updated_at: daysAgo(10), max_age_days: 14 }, NOW)).toBe(true)
    expect(feedFresh({ updated_at: daysAgo(2), max_age_days: 1 }, NOW)).toBe(false)
    expect(feedFresh({ updated_at: null }, NOW)).toBe(false)
    expect(feedFresh(null, NOW)).toBe(false)
  })
})

describe('vue « Sources » de la page Veille', () => {
  const state = (modules: string[], feeds: FeedStatus[]): Pick<ModulesState, 'modules' | 'feeds'> => ({ modules: modules.map(id => installed(id)), feeds })

  it('état, âge, seuil, origine et licence de chaque base ; non installée sans date', () => {
    const v = veilleSourcesOf(state(['osv-db', 'kev', 'eol'], [
      feed('osv-db', { max_age_days: 7, origin: 'bundle', updated_at: daysAgo(2) }),
      feed('kev', { max_age_days: 7, updated_at: daysAgo(9), status: 'stale' }),
      feed('eol', { status: 'missing', updated_at: null }),
    ]), index(['osv-db', 'kev']), NOW)
    const row = (id: string) => v.sources.find(s => s.id === id)!
    expect(row('osv-db')).toMatchObject({ name: 'Base osv-db', watch: true, installed: true, status: 'ok', age_days: 2, max_age_days: 7, fresh: true, origin: 'bundle', license: 'CC0-1.0' })
    expect(row('kev')).toMatchObject({ status: 'stale', age_days: 9, fresh: false, origin: 'download' })
    expect(row('eol')).toMatchObject({ status: 'missing', updated_at: null, age_days: null, fresh: false, origin: null, name: 'eol' })
    expect(row('csaf')).toMatchObject({ installed: false, status: null, updated_at: null, fresh: false, max_age_days: 7 })
    expect(row('trivy-db')).toMatchObject({ watch: false, installed: false })
    expect(v.stale).toEqual(['kev', 'eol'])
    expect(v.offline).toBe(true)
    expect(v.generated_at).toBe('2026-12-13T12:00:00Z')
  })

  it('une base en échec garde son état mais ne montre ni date ni origine', () => {
    const v = veilleSourcesOf(state(['cert-fr'], [feed('cert-fr', { status: 'failed', updated_at: null, origin: 'download' })]), null, NOW)
    expect(v.sources.find(s => s.id === 'cert-fr')).toMatchObject({ status: 'failed', updated_at: null, origin: null, fresh: false })
    expect(v.stale).toEqual(['cert-fr'])
    expect(v.offline).toBe(false)
  })
})

describe('couverture W20 et fraîcheur', () => {
  const ctx = (osv: Partial<FeedStatus>): CoverageContext => ({
    installed: [installed('osv-scanner'), installed('osv-db', { options: { ecosystems: ['npm', 'PyPI'] } })],
    feeds: [feed('osv-db', osv)],
    index: null,
  })

  it('une base plus vieille que son seuil ne couvre plus rien', () => {
    const old = watchSources(ctx({ updated_at: daysAgo(10), max_age_days: 7 }), NOW)
    const osv = old.views.find(v => v.id === 'osv')!
    expect(osv).toMatchObject({ scanner_active: true, feed_status: 'ok', age_days: 10, max_age_days: 7, fresh: false, active: false, types: [] })
    expect(old.types.get('osv')?.size ?? 0).toBe(0)
  })

  it('dans son seuil, la même base couvre ses écosystèmes', () => {
    const recent = watchSources(ctx({ updated_at: daysAgo(10), max_age_days: 14 }), NOW)
    const osv = recent.views.find(v => v.id === 'osv')!
    expect(osv).toMatchObject({ fresh: true, active: true })
    expect(osv.types).toEqual(['npm', 'pypi'])
  })
})

describe('option watch de l’export hors ligne', () => {
  const p = requestParamSchemas['export-bundle']
  it('bases de veille seules acceptées, export vide refusé', () => {
    expect(p.safeParse({ modules: [], watch: true }).success).toBe(true)
    expect(p.safeParse({ modules: [] }).success).toBe(false)
    expect(p.safeParse({ modules: [], watch: false }).success).toBe(false)
    expect(p.safeParse({ modules: ['gitleaks'], watch: false }).success).toBe(true)
    expect(p.safeParse({ schedule: { enabled: true, every_days: 7, keep: 2, modules: [], watch: true } }).success).toBe(true)
  })
})
