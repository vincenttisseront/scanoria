// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P2 (1.2) : chemins d'attaque (server/critical/paths.ts), lecture du graphe
// des imports internes (reach-index 1.1.0) et des gardes d'authentification
// (surface-index 1.1.0), sans base de données.

import { describe, expect, it } from 'vitest'
import { computeAttackPaths, MAX_FINDINGS, MAX_HOPS, MAX_PATHS_PER_FINDING } from '../../server/critical/paths'
import type { FindingInput } from '../../server/critical/compute'
import { parseReachSarif, type ReachEntry, type ReachIndex, type ReachLocal } from '../../server/ai/reach'
import { parseSurfaceSarif, type SurfaceData, type SurfaceRoute } from '../../server/surface/parse'

function reach(local: [string, string][] | undefined, entries: Partial<ReachEntry>[] = [], over: Partial<ReachIndex> = {}): ReachIndex {
  return {
    languages: ['python', 'javascript'],
    files: 10,
    truncated: false,
    entries: entries.map(e => ({ kind: 'import', path: 'x.py', line: 1, module: 'm', symbol: '', excerpt: '', ...e }) as ReachEntry),
    ...(local ? { local: local.map(([from, to]): ReachLocal => ({ from, to, line: 1 })) } : {}),
    ...over,
  }
}

function surface(routes: Partial<SurfaceRoute>[]): SurfaceData {
  return {
    version: 1, scan_id: 's', module_version: null, languages: [], frameworks: [],
    routes: routes.map(r => ({ method: 'GET', path: '/x', framework: 'flask', language: 'python', file: 'app.py', line: 3, ...r })),
    entrypoints: [], forms: [], openapi: [], llm_hint: false,
    totals: { routes: routes.length, entrypoints: 0, forms: 0, openapi: 0 }, truncated: false,
  } as SurfaceData
}

const finding = (over: Partial<FindingInput>): FindingInput => ({ id: 'f1', path: null, category: 'sast', package: null, ...over })

describe('chemins d\'attaque', () => {
  it('relie une route au fichier d\'un résultat SAST par les imports internes', () => {
    const out = computeAttackPaths({
      surface: surface([{ file: 'app.py', path: '/items', auth: 'not-seen' }]),
      reach: reach([['app.py', 'svc/items.py'], ['svc/items.py', 'db/query.py']]),
      findings: [finding({ path: 'db/query.py' })],
    })
    expect(out.coverage).toEqual({ graph: true, entries: 1, truncated: false })
    expect(out.paths).toHaveLength(1)
    expect(out.paths[0]).toMatchObject({ finding_id: 'f1', rank: 0, kind: 'sink', chain: ['app.py', 'svc/items.py', 'db/query.py'], target: 'db/query.py' })
    expect(out.paths[0]!.entry).toMatchObject({ method: 'GET', route: '/items', auth: 'not-seen', line: 3 })
  })

  it('prend la route sans garde d\'un fichier, puis les chemins sans garde et courts d\'abord', () => {
    const out = computeAttackPaths({
      surface: surface([
        { file: 'a.py', path: '/admin', auth: 'seen' },
        { file: 'a.py', path: '/open', auth: 'not-seen' },
        { file: 'b.py', path: '/b', auth: 'seen' },
        { file: 'c.py', path: '/c' },
        { file: 'd.py', path: '/d', auth: 'not-seen' },
      ]),
      reach: reach([['a.py', 'm.py'], ['m.py', 'sink.py'], ['b.py', 'sink.py'], ['c.py', 'sink.py'], ['d.py', 'x.py'], ['x.py', 'm.py']]),
      findings: [finding({ path: 'sink.py' })],
    })
    expect(out.paths).toHaveLength(MAX_PATHS_PER_FINDING)
    expect(out.paths.map(p => [p.entry.route, p.entry.auth, p.chain.length])).toEqual([
      ['/open', 'not-seen', 3], ['/d', 'not-seen', 4], ['/c', null, 2],
    ])
    expect(out.paths[0]!.entry.others).toBe(1)
    expect(out.paths.map(p => p.rank)).toEqual([0, 1, 2])
  })

  it('relie une route à l\'import du composant d\'un résultat de dépendance', () => {
    const out = computeAttackPaths({
      surface: surface([{ file: 'web/server.js', framework: 'express', language: 'javascript', path: '/u', auth: 'seen' }]),
      reach: reach([['web/server.js', 'web/util.js']], [
        { path: 'web/util.js', module: 'lodash' },
        { path: 'tools/build.js', module: 'lodash' },
        { kind: 'call', path: 'web/server.js', module: 'lodash' },
      ]),
      findings: [finding({ category: 'sca', package: { ecosystem: 'npm', name: 'lodash' } })],
    })
    expect(out.paths).toHaveLength(1)
    expect(out.paths[0]).toMatchObject({ kind: 'dependency', chain: ['web/server.js', 'web/util.js'], target: 'lodash' })
  })

  it('sans graphe d\'imports : seul le fichier même de la route', () => {
    const out = computeAttackPaths({
      surface: surface([{ file: 'app.py' }]),
      reach: reach(undefined),
      findings: [finding({ id: 'same', path: './app.py' }), finding({ id: 'other', path: 'lib.py' })],
    })
    expect(out.coverage.graph).toBe(false)
    expect(out.paths.map(p => [p.finding_id, p.chain])).toEqual([['same', ['app.py']]])
  })

  it('borne la profondeur, ignore les boucles et les catégories hors SAST et SCA', () => {
    const chain: [string, string][] = Array.from({ length: MAX_HOPS + 2 }, (_, i) => [`f${i}.py`, `f${i + 1}.py`])
    const out = computeAttackPaths({
      surface: surface([{ file: 'f0.py' }]),
      reach: reach([...chain, ['f1.py', 'f0.py']]),
      findings: [
        finding({ id: 'deep', path: `f${MAX_HOPS + 2}.py` }),
        finding({ id: 'edge', path: `f${MAX_HOPS}.py` }),
        finding({ id: 'secret', category: 'secrets', path: 'f1.py' }),
        finding({ id: 'nopath', path: null }),
      ],
    })
    expect(out.paths.map(p => p.finding_id)).toEqual(['edge'])
    expect(out.paths[0]!.chain).toHaveLength(MAX_HOPS + 1)
  })

  it('sans surface : aucun chemin, couverture vide', () => {
    const out = computeAttackPaths({ surface: null, reach: null, findings: [finding({ path: 'a.py' })] })
    expect(out).toEqual({ paths: [], coverage: { graph: false, entries: 0, truncated: false } })
  })

  it('écarte les chemins à caractère de contrôle et signale les résultats au-delà de la borne', () => {
    const out = computeAttackPaths({
      surface: surface([{ file: 'a\n.py' }, { file: 'b.py' }]),
      reach: reach([]),
      findings: [finding({ id: 'x', path: 'a\n.py' }), finding({ id: 'y', path: 'b.py' }), ...Array.from({ length: MAX_FINDINGS }, (_, i) => finding({ id: `z${i}`, path: 'zz.py' }))],
    })
    expect(out.paths.map(p => p.finding_id)).toEqual(['y'])
    expect(out.coverage).toEqual({ graph: true, entries: 2, truncated: true })
  })

  it('index incomplet : signalé tronqué', () => {
    const out = computeAttackPaths({ surface: surface([{ file: 'a.py' }]), reach: reach([], [], { truncated: true }), findings: [] })
    expect(out.coverage.truncated).toBe(true)
  })
})

describe('index du runner', () => {
  const sarif = (results: unknown[], version: string | null = '1.1.0') => ({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'reach-index', version } }, properties: { 'scanoria/reach-index': { languages: ['python'], files: 2 } }, results }],
  })
  const local = (uri: string, module: unknown, line: unknown = 1) => ({
    ruleId: 'reach-index/local',
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }],
    properties: { module },
  })

  it('lit les arêtes internes à part des imports, et refuse les chemins douteux', () => {
    const idx = parseReachSarif(sarif([
      local('src/a%20b.py', 'src/c.py', 4),
      local('src/a.py', '../etc/passwd'),
      local('src/a.py', '/etc/passwd'),
      local('src/a.py', 'src/a.py'),
      local('src/a.py', 42),
      local('../x.py', 'src/c.py'),
      local('src/a.py', 'src/d.py', 0),
      { ruleId: 'reach-index/import', locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.py' }, region: { startLine: 1 } } }], properties: { module: 'yaml' } },
    ]))!
    expect(idx.local).toEqual([{ from: 'src/a b.py', to: 'src/c.py', line: 4 }])
    expect(idx.entries.map(e => e.module)).toEqual(['yaml'])
  })

  it('index reach-index 1.0.0 ou sans version : graphe absent, pas vide', () => {
    expect(parseReachSarif(sarif([], '1.0.0'))!.local).toBeUndefined()
    expect(parseReachSarif(sarif([], null))!.local).toBeUndefined()
    expect(parseReachSarif(sarif([], '2.0'))!.local).toEqual([])
    const out = computeAttackPaths({ surface: surface([{ file: 'a.py' }]), reach: parseReachSarif(sarif([], '1.0.0')), findings: [] })
    expect(out.coverage.graph).toBe(false)
  })

  it('lit la garde d\'une route et ignore une valeur inconnue', () => {
    const route = (path: string, auth: unknown) => ({
      ruleId: 'surface-index/route',
      locations: [{ physicalLocation: { artifactLocation: { uri: 'app.py' }, region: { startLine: 2 } } }],
      properties: { method: 'GET', path, framework: 'flask', language: 'python', auth },
    })
    const s = parseSurfaceSarif({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'surface-index', version: '1.1.0' } }, properties: { 'scanoria/surface': {} },
        results: [route('/a', 'seen'), route('/b', 'not-seen'), route('/c', 'peut-être'), route('/d', undefined)] }],
    }, 's1')!
    expect(s.routes.map(r => [r.path, r.auth])).toEqual([['/a', 'seen'], ['/b', 'not-seen'], ['/c', undefined], ['/d', undefined]])
  })
})
