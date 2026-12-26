// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T4 (1.6.9) : routes du code comparées aux routes en ligne, relevées par le
// module online-check (scan-tools/dast/routes.py). Le relevé cite des adresses
// choisies par l'application testée : chaque champ est revalidé et borné.

/** Relevés gardés par analyse ; les suivants (scripts, TLS, version…) s'ajoutent ici. */
export const FACT_KINDS = ['routes', 'tls', 'scripts', 'roles', 'api', 'cves', 'version'] as const
export type FactKind = (typeof FACT_KINDS)[number]

export const ROUTE_STATES = ['open', 'protected', 'redirect', 'absent', 'error', 'unknown', 'skipped'] as const
export type RouteState = (typeof ROUTE_STATES)[number]
/** Garde vue à côté de la route dans le code ; none : adresse que le code n'annonce pas. */
export const ROUTE_CODE = ['seen', 'not-seen', 'unknown', 'none'] as const
export type RouteCode = (typeof ROUTE_CODE)[number]
export const ROUTE_FLAGS = ['guard-missing-online', 'sensitive-route-open', 'undeclared-route-open'] as const
export const ROUTE_WHY = ['method', 'action', 'budget'] as const
const METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'ANY'] as const

export interface OnlineRoute {
  method: (typeof METHODS)[number]
  path: string
  code: RouteCode
  online: RouteState
  status: number | null
  /** Pourquoi la route n'a pas été demandée. */
  why: (typeof ROUTE_WHY)[number] | null
  /** Règle du résultat signalé pour cette route. */
  flag: (typeof ROUTE_FLAGS)[number] | null
  /** Adresse réelle quand la route est montée sous un préfixe. */
  under: string | null
}

export interface RoutesReport {
  code: OnlineRoute[]
  online: OnlineRoute[]
  /** Adresses en ligne inconnues du code, avant la limite d'affichage. */
  online_total: number
  /** Faux : budget ou limite atteints, une route absente de la liste ne prouve rien. */
  complete: boolean
  /** Faux : aucune route du code n'était connue, rien n'a été comparé. */
  declared: boolean
  /** Vrai : le test passait par l'authentification de la cible, « ouverte » ne vaut que derrière elle. */
  gated: boolean
}

const MAX_CODE = 400
const MAX_ONLINE = 200
// eslint-disable-next-line no-control-regex
const PATH_RE = /^\/(?!\/)[^\s\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]{0,299}$/

const oneOf = <T extends string>(list: readonly T[], v: unknown): T | null => list.find(x => x === v) ?? null
const path = (v: unknown) => typeof v === 'string' && PATH_RE.test(v) ? v : null

function routeOf(v: unknown): OnlineRoute | null {
  if (!v || typeof v !== 'object') return null
  const r = v as Record<string, unknown>
  const method = oneOf(METHODS, r.method)
  const code = oneOf(ROUTE_CODE, r.code)
  const online = oneOf(ROUTE_STATES, r.online)
  const where = path(r.path)
  if (!method || !code || !online || !where) return null
  const status = typeof r.status === 'number' && Number.isInteger(r.status) && r.status >= 100 && r.status <= 599 ? r.status : null
  return { method, path: where, code, online, status, why: online === 'skipped' ? oneOf(ROUTE_WHY, r.why) : null, flag: oneOf(ROUTE_FLAGS, r.flag), under: path(r.under) }
}
const list = (v: unknown, max: number) => (Array.isArray(v) ? v : []).slice(0, max).flatMap(x => routeOf(x) ?? [])

/** Lecture tolérante du relevé ; null si ce n'en est pas un. */
export function parseRoutes(v: unknown): RoutesReport | null {
  if (!v || typeof v !== 'object') return null
  const r = v as Record<string, unknown>
  if (!Array.isArray(r.code) || !Array.isArray(r.online)) return null
  const online = list(r.online, MAX_ONLINE)
  const total = typeof r.online_total === 'number' && Number.isInteger(r.online_total) ? Math.min(Math.max(r.online_total, online.length), 100_000) : online.length
  return { code: list(r.code, MAX_CODE), online, online_total: total, complete: r.complete === true, declared: r.declared === true, gated: r.gated === true }
}

/** Groupes de l'écran ; « à regarder » : routes signalées par un résultat, et routes en erreur. */
export const ROUTE_GROUPS = ['attention', 'open', 'protected', 'absent', 'undeclared', 'unknown', 'skipped'] as const
export type RouteGroup = (typeof ROUTE_GROUPS)[number]

export function routeGroups(r: RoutesReport): Record<RouteGroup, OnlineRoute[]> {
  const asked = r.code.filter(x => x.online !== 'skipped')
  return {
    attention: [...r.code, ...r.online].filter(x => x.flag || x.online === 'error'),
    open: asked.filter(x => x.online === 'open'),
    protected: asked.filter(x => x.online === 'protected'),
    absent: asked.filter(x => x.online === 'absent'),
    undeclared: r.online.filter(x => x.online !== 'skipped'),
    unknown: asked.filter(x => x.online === 'unknown' || x.online === 'redirect'),
    skipped: [...r.code, ...r.online].filter(x => x.online === 'skipped'),
  }
}
