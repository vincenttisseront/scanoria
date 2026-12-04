// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Graphe de dépendances du SBOM : liens lus dans dependencies[] (sans la
// racine, dédoublonnés) et chemins les plus courts jusqu'au composant visé.

import { describe, expect, it } from 'vitest'
import { parseSbom } from '../../server/sbom/ingest'
import { comparableName, shortestPaths } from '../../server/sbom/paths'

const doc = {
  bomFormat: 'CycloneDX', specVersion: '1.6',
  metadata: { component: { 'bom-ref': 'app', 'name': 'demo' } },
  components: [
    { 'bom-ref': 'r-express', 'name': 'express', 'purl': 'pkg:npm/express@4.21.2' },
    { 'bom-ref': 'r-body', 'name': 'body-parser', 'purl': 'pkg:npm/body-parser@1.20.3' },
    { 'bom-ref': 'r-qs', 'name': 'qs', 'purl': 'pkg:npm/qs@6.13.0' },
    { 'bom-ref': 'r-sans', 'name': 'sans purl' },
  ],
  dependencies: [
    { ref: 'app', dependsOn: ['r-express'] },
    { ref: 'r-express', dependsOn: ['r-body', 'r-qs', 'r-qs', 'r-express', 'r-sans', 'inconnu'] },
    { ref: 'r-body', dependsOn: ['r-qs'] },
    { ref: 'r-qs' },
    { ref: 'inconnu', dependsOn: ['r-qs'] },
  ],
}

describe('graphe du SBOM', () => {
  it('lit les liens entre composants connus, sans racine, doublon ni boucle', () => {
    const { edges, coverage } = parseSbom(doc)
    expect(edges).toEqual([
      { parent: 'pkg:npm/body-parser@1.20.3', child: 'pkg:npm/qs@6.13.0' },
      { parent: 'pkg:npm/express@4.21.2', child: 'pkg:npm/body-parser@1.20.3' },
      { parent: 'pkg:npm/express@4.21.2', child: 'pkg:npm/qs@6.13.0' },
    ])
    expect(coverage).toMatchObject({ edges: 3, direct_known: true })
    expect(coverage).not.toHaveProperty('edges_truncated')
  })

  it('rend un graphe vide pour un document sans dependencies[]', () => {
    const { edges, coverage } = parseSbom({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [{ name: 'a', purl: 'pkg:npm/a@1' }] })
    expect(edges).toEqual([])
    expect(coverage.edges).toBe(0)
  })

  it('trouve les chemins les plus courts jusqu’à une dépendance directe', () => {
    const parents = new Map([
      ['qs', ['body', 'express']],
      ['body', ['express']],
      ['express', []],
    ])
    const direct = (p: string) => p === 'express'
    const r = shortestPaths(['qs'], parents, direct)
    expect(r.paths).toEqual([['express', 'qs'], ['express', 'body', 'qs']])
    expect(r.total).toBe(2)
    expect(r.truncated).toBe(false)
  })

  it('s’arrête sur un composant sans parent connu et ignore les cycles', () => {
    const parents = new Map([['c', ['b']], ['b', ['a', 'c']], ['a', ['b']]])
    const r = shortestPaths(['c'], parents, () => null)
    expect(r.paths).toEqual([['a', 'b', 'c']])
  })

  it('borne le nombre de chemins renvoyés', () => {
    const parents = new Map<string, string[]>([['t', Array.from({ length: 20 }, (_, i) => `p${String(i).padStart(2, '0')}`)]])
    const r = shortestPaths(['t'], parents, p => p !== 't', 8)
    expect(r.paths).toHaveLength(8)
    expect(r.total).toBe(20)
  })

  it('compare les noms selon l’écosystème', () => {
    expect(comparableName('pypi', 'Typing_Extensions')).toBe('typing-extensions')
    expect(comparableName('maven', 'org.apache/commons')).toBe('org.apache:commons')
    expect(comparableName('npm', '@Scope/Pkg')).toBe('@scope/pkg')
  })
})
