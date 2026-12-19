// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.6 (W19, docs/VEILLE.md) : âge et seuil de chaque base de la veille. Les
// bases de veille (WATCH_FEEDS, transportées par le lot hors ligne « veille »)
// et les bases des scanners que la couverture W20 utilise (trivy-db,
// grype-db) : état, date d'origine (gardée par un lot hors ligne), âge, seuil
// (âge maximal du manifeste, sinon 7 jours, comme G16), origine (lot hors
// ligne ou miroir, sinon téléchargement). Une base plus vieille que son seuil
// est signalée et ne couvre plus rien (W20) ; aucune n'entre dans le verdict.

import { getConfig } from '../utils/config'
import { latestModules, readCatalogIndex, readModulesState, type CatalogIndex, type FeedStatus, type ModulesState } from '../utils/catalog'
import { FEED_ALERT_DAYS } from '#shared/analysis'
import { SOURCE_MODULES, WATCH_FEEDS, feedAgeDays, feedFresh } from '#shared/veille'

export interface VeilleSourceRow {
  id: string
  name: string
  /** Base de veille (lot « veille ») ; sinon base d'un scanner lue par la couverture W20. */
  watch: boolean
  installed: boolean
  status: FeedStatus['status'] | null
  updated_at: string | null
  age_days: number | null
  max_age_days: number
  /** Installée, avec une date, et pas plus vieille que son seuil. */
  fresh: boolean
  origin: 'bundle' | 'download' | null
  license: string | null
}

export interface VeilleSources {
  generated_at: string
  sources: VeilleSourceRow[]
  /** Bases installées trop anciennes ou sans données. */
  stale: string[]
  /** Au moins une base installée vient d'un lot hors ligne ou d'un miroir. */
  offline: boolean
}

/** Bases suivies : les bases de veille, puis celles des scanners de la couverture. */
export function sourceIds(): string[] {
  const scanners = Object.values(SOURCE_MODULES).map(s => s.feed).filter(f => !(WATCH_FEEDS as readonly string[]).includes(f))
  return [...WATCH_FEEDS, ...new Set(scanners)]
}

export function veilleSourcesOf(modules: Pick<ModulesState, 'modules' | 'feeds'>, index: CatalogIndex | null, now = Date.now()): VeilleSources {
  const latest = latestModules(index)
  const rows = sourceIds().map((id): VeilleSourceRow => {
    const installed = modules.modules.some(m => m.id === id)
    const f = installed ? modules.feeds.find(x => x.id === id) ?? null : null
    const entry = latest.get(id)
    const usable = f?.status === 'ok' || f?.status === 'stale'
    return {
      id,
      name: entry?.name ?? id,
      watch: (WATCH_FEEDS as readonly string[]).includes(id),
      installed,
      status: installed ? f?.status ?? 'missing' : null,
      updated_at: usable ? f?.updated_at ?? null : null,
      age_days: usable ? feedAgeDays(f?.updated_at, now) : null,
      max_age_days: f?.max_age_days ?? FEED_ALERT_DAYS,
      fresh: installed && usable && feedFresh(f, now),
      origin: usable ? f?.origin ?? 'download' : null,
      license: entry?.license?.spdx ?? null,
    }
  })
  return {
    generated_at: new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    sources: rows,
    stale: rows.filter(r => r.installed && !r.fresh).map(r => r.id),
    offline: rows.some(r => r.origin === 'bundle'),
  }
}

export async function veilleSources(now = Date.now()): Promise<VeilleSources> {
  const cfg = getConfig()
  const [index, modules] = await Promise.all([readCatalogIndex(cfg.catalogIndexFile), readModulesState(cfg.modulesStateFile)])
  return veilleSourcesOf(modules, index, now)
}
