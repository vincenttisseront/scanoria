// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T4 (1.6.9) : relevé des routes en ligne. Il cite des adresses choisies par
// l'application testée : tout est revalidé, rien n'est jamais inventé.

import { describe, expect, it } from 'vitest'
import { parseRoutes, routeGroups } from '../../shared/online-routes'

const route = (over: object = {}) => ({ method: 'GET', path: '/a', code: 'seen', online: 'open', status: 200, ...over })
const report = (code: unknown[], online: unknown[] = [], over: object = {}) => parseRoutes({ code, online, online_total: online.length, complete: true, declared: true, ...over })

describe('relevé des routes en ligne', () => {
  it('ce qui n\'est pas un relevé est refusé', () => {
    for (const v of [null, 5, 'x', [], {}, { code: [] }, { code: {}, online: [] }]) expect(parseRoutes(v)).toBeNull()
  })

  it('routes hostiles ou mal formées écartées, champs inconnus neutralisés', () => {
    const bad = [
      { path: '//ailleurs.exemple.test/' }, { path: 'https://ailleurs.exemple.test/' }, { path: '/a\u202egnp' }, { path: '/a\nb' }, { path: `/${'x'.repeat(300)}` },
      { method: 'TRACE' }, { online: 'saine' }, { code: 'oui' }, { path: 5 },
    ].map(route)
    expect(report([...bad, null, 5])?.code).toEqual([])
    expect(report([route({ status: 9999, why: 'x', flag: '<b>', under: '//x' })])?.code[0]).toEqual({ method: 'GET', path: '/a', code: 'seen', online: 'open', status: null, why: null, flag: null, under: null })
  })

  it('bornes, et incomplet par défaut', () => {
    const many = Array.from({ length: 900 }, (_, i) => route({ path: `/r${i}` }))
    const r = parseRoutes({ code: many, online: many.map(x => ({ ...x, code: 'none' })), online_total: 5e9 })!
    expect([r.code.length, r.online.length, r.online_total, r.complete, r.declared]).toEqual([400, 200, 100_000, false, false])
    expect(report([], [route({ code: 'none' })], { online_total: 'x' })?.online_total).toBe(1)
  })

  it('groupes : non demandée et sans conclusion ne sont jamais comptées ouvertes ni protégées', () => {
    const g = routeGroups(report([
      route({ path: '/admin', flag: 'guard-missing-online' }), route({ path: '/', code: 'not-seen' }), route({ path: '/c', online: 'protected' }), route({ path: '/d', online: 'absent' }),
      route({ path: '/e', online: 'skipped', why: 'method' }), route({ path: '/f', online: 'unknown' }), route({ path: '/g', online: 'redirect' }), route({ path: '/h', online: 'error' }),
    ], [route({ path: '/debug', code: 'none', flag: 'undeclared-route-open' }), route({ path: '/logout', code: 'none', online: 'skipped', why: 'action' })])!)
    expect(Object.fromEntries(Object.entries(g).map(([k, v]) => [k, v.map(x => x.path)]))).toEqual({
      attention: ['/admin', '/h', '/debug'], open: ['/admin', '/'], protected: ['/c'], absent: ['/d'], undeclared: ['/debug'], unknown: ['/f', '/g'], skipped: ['/e', '/logout'],
    })
  })
})
