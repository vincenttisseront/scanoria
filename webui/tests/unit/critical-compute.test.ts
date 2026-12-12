// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// P1 (1.2) : signaux des zones critiques et calcul du score de criticité
// (server/critical/signals.ts, compute.ts), sans base de données.

import { describe, expect, it } from 'vitest'
import { callSignal, importSignal, pathSignals, words } from '../../server/critical/signals'
import { computeCritical, MAX_ZONE_ROWS, type FindingInput } from '../../server/critical/compute'
import type { ReachEntry, ReachIndex } from '../../server/ai/reach'
import type { SurfaceData } from '../../server/surface/parse'

const zones = (p: string) => pathSignals(p).map(s => s.zone)

function reach(entries: Partial<ReachEntry>[], over: Partial<ReachIndex> = {}): ReachIndex {
  return {
    languages: ['python', 'javascript'],
    files: 10,
    truncated: false,
    entries: entries.map(e => ({ kind: 'import', path: 'x.py', line: 1, module: 'm', symbol: '', excerpt: '', ...e }) as ReachEntry),
    ...over,
  }
}

function surface(routes: string[]): SurfaceData {
  return {
    version: 1, scan_id: 's', module_version: null, languages: [], frameworks: [],
    routes: routes.map(file => ({ method: 'GET', path: '/x', framework: 'flask', language: 'python', file, line: 1 })),
    entrypoints: [], forms: [], openapi: [], llm_hint: false,
    totals: { routes: routes.length, entrypoints: 0, forms: 0, openapi: 0 }, truncated: false,
  } as SurfaceData
}

const finding = (over: Partial<FindingInput>): FindingInput => ({ id: 'f1', path: null, category: 'sast', package: null, ...over })

describe('signaux de chemin', () => {
  it('découpe les mots par séparateurs et camelCase', () => {
    expect(words('AuthGuard_service-v2')).toEqual(['auth', 'guard', 'service', 'v2'])
    expect(words('OAuth2Client')).toEqual(['oauth2', 'client'])
  })

  it('classe chaque zone depuis le seul chemin', () => {
    expect(zones('src/auth/session.ts')).toEqual(['Z2'])
    expect(zones('app/controllers/user.rb')).toEqual(['Z1'])
    expect(zones('db/migrations/001.sql')).toEqual(['Z3'])
    expect(zones('.env.production')).toEqual(['Z3'])
    expect(zones('config/production.yml')).toEqual(['Z7'])
    expect(zones('.github/workflows/release.yml')).toEqual(['Z6'])
    expect(zones('Dockerfile')).toEqual(['Z6'])
    expect(zones('package-lock.json')).toEqual(['Z6'])
    expect(zones('infra/main.tf')).toEqual(['Z7'])
    expect(zones('AGENTS.md')).toEqual(['Z8'])
    expect(zones('.cursor/rules/base.mdc')).toEqual(['Z8'])
    expect(zones('models/clf.pkl')).toEqual(['Z8'])
  })

  it('ne classe ni le code vendorisé ni un mot partiel', () => {
    expect(zones('node_modules/passport/lib/auth.js')).toEqual([])
    expect(zones('vendor/github.com/x/auth/a.go')).toEqual([])
    expect(zones('src/author.ts')).toEqual([])
    expect(zones('docs/README.md')).toEqual([])
  })

  it('un fichier de test ne garde que la CI et les fichiers d’agents', () => {
    expect(zones('tests/auth/test_login.py')).toEqual([])
    expect(zones('tests/fixtures/AGENTS.md')).toEqual(['Z8'])
  })

  it('refuse un chemin démesuré sans lever', () => {
    expect(pathSignals('a/'.repeat(600))).toEqual([])
  })

  it('reconnaît imports et appels dangereux, par module exact ou préfixe', () => {
    expect(importSignal('jsonwebtoken')).toEqual({ zone: 'Z2', signal: 'import:jsonwebtoken' })
    expect(importSignal('django.contrib.auth.models')?.zone).toBe('Z2')
    expect(importSignal('child_process')?.zone).toBe('Z4')
    expect(importSignal('pgadmin')).toBeNull()
    expect(callSignal('os', 'system')).toEqual({ zone: 'Z4', signal: 'call:os.system' })
    expect(callSignal('os', 'getcwd')).toBeNull()
  })
})

describe('calcul du chemin critique', () => {
  it('donne 2 en zone, 0 hors zone, null sans chemin ni paquet', () => {
    const out = computeCritical({
      paths: ['src/auth/login.py', 'src/util.py'], surface: null, reach: null, config: null,
      findings: [finding({ id: 'a', path: 'src/auth/login.py' }), finding({ id: 'b', path: 'src/util.py' }), finding({ id: 'c' })],
    })
    expect(out.findings).toEqual([
      { finding_id: 'a', score: 2, zones: ['Z2'] },
      { finding_id: 'b', score: 0, zones: [] },
      { finding_id: 'c', score: null, zones: [] },
    ])
    expect(out.counts.Z2).toBe(1)
    expect(out.coverage).toMatchObject({ tree_listed: true, surface: false, reach: false })
  })

  it('un secret dans la CI ou la livraison vaut 3', () => {
    const out = computeCritical({
      paths: null, surface: null, reach: null, config: null,
      findings: [finding({ id: 's', path: '.github/workflows/deploy.yml', category: 'secrets' }), finding({ id: 't', path: 'src/auth/a.py', category: 'secrets' })],
    })
    expect(out.findings.map(f => f.score)).toEqual([3, 2])
    expect(out.coverage.tree_listed).toBe(false)
  })

  it('surface-index et reach-index placent des fichiers en zone', () => {
    const out = computeCritical({
      paths: ['app/views.py', 'app/run.py'],
      surface: surface(['app/views.py', 'tests/test_views.py']),
      reach: reach([{ path: 'app/run.py', kind: 'call', module: 'subprocess', symbol: 'run' }]),
      config: null,
      findings: [finding({ id: 'v', path: 'app/views.py' }), finding({ id: 'r', path: 'app/run.py' })],
    })
    expect(out.findings).toEqual([
      { finding_id: 'v', score: 2, zones: ['Z1'] },
      { finding_id: 'r', score: 2, zones: ['Z4'] },
    ])
    expect(out.zones.find(z => z.path === 'tests/test_views.py')).toBeUndefined()
    expect(out.zones.find(z => z.path === 'app/run.py')?.signal).toBe('import:subprocess')
  })

  it('dépendance : 2 importée depuis une zone, 1 ailleurs, 0 jamais importée (npm couvert), null sinon', () => {
    const r = reach([
      { path: 'routes/api.js', module: 'lodash/merge' },
      { path: 'lib/fmt.js', module: 'chalk' },
    ])
    const pkg = (name: string, ecosystem = 'npm') => ({ ecosystem, name })
    const out = computeCritical({
      paths: ['routes/api.js', 'lib/fmt.js'], surface: null, reach: r, config: null,
      findings: [
        finding({ id: 'l', category: 'sca', package: pkg('lodash') }),
        finding({ id: 'c', category: 'sca', package: pkg('chalk') }),
        finding({ id: 'n', category: 'sca', package: pkg('left-pad') }),
        finding({ id: 'p', category: 'sca', package: pkg('requests', 'PyPI') }),
        finding({ id: 'g', category: 'sca', package: pkg('github.com/x/y', 'Go') }),
      ],
    })
    expect(out.findings.map(f => [f.finding_id, f.score])).toEqual([['l', 2], ['c', 1], ['n', 0], ['p', null], ['g', null]])
    expect(out.zones.filter(z => z.zone === 'Z5').map(z => [z.purl, z.signal])).toEqual([
      ['npm/chalk', 'reach:import'], ['npm/lodash', 'reach:import-from-zone'],
    ])
  })

  it('un index tronqué ne permet jamais de dire « jamais importée »', () => {
    const out = computeCritical({
      paths: [], surface: null, reach: reach([], { truncated: true }), config: null,
      findings: [finding({ id: 'n', category: 'sca', package: { ecosystem: 'npm', name: 'left-pad' } })],
    })
    expect(out.findings[0]!.score).toBeNull()
  })

  it('.scanoria.yml ajoute une zone, refuse un motif invalide et ne la place que sur des fichiers connus', () => {
    const out = computeCritical({
      paths: ['src/pay/charge.ts', 'src/other.ts'], surface: null, reach: null,
      config: { add: [{ path: 'src/pay/**', zone: 'Z3', reason: 'paiement' }, { path: 'a/[x]', zone: 'Z1', reason: 'mauvais' }] },
      findings: [finding({ id: 'p', path: 'src/pay/charge.ts' })],
    })
    expect(out.findings[0]).toEqual({ finding_id: 'p', score: 2, zones: ['Z3'] })
    expect(out.zones).toEqual([{ zone: 'Z3', path: 'src/pay/charge.ts', purl: null, signal: 'config', source: 'config' }])
    expect(out.coverage.config_rejected).toBe(1)
  })

  it('une exclusion retire les signaux automatiques, jamais un ajout', () => {
    const out = computeCritical({
      paths: ['src/auth/a.ts'], surface: null, reach: null,
      config: { exclude: [{ path: 'src/auth/**', reason: 'r' }] },
      findings: [finding({ id: 'a', path: 'src/auth/a.ts' })],
    })
    expect(out.findings[0]!.score).toBe(0)
  })

  it('est déterministe et plafonne les lignes en gardant les zones rares', () => {
    const paths = Array.from({ length: MAX_ZONE_ROWS + 50 }, (_, i) => `routes/r${i}.js`)
    paths.push('AGENTS.md')
    const input = { paths, surface: null, reach: null, config: null, findings: [] }
    const a = computeCritical(input)
    expect(a.truncated).toBe(true)
    expect(a.zones).toHaveLength(MAX_ZONE_ROWS)
    expect(a.counts.Z1).toBe(MAX_ZONE_ROWS + 50)
    expect(a.zones[0]).toMatchObject({ zone: 'Z8', path: 'AGENTS.md' })
    expect(computeCritical(input)).toEqual(a)
  })
})
