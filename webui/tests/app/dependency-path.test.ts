// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemin d'introduction dans la fiche d'un résultat de dépendance : graphe en
// couches de l'application au composant vulnérable, chemin le plus court mis
// en avant, choix d'un autre chemin, repli sans graphe et sans SBOM.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import DependencyPath from '~/components/findings/DependencyPath.vue'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
})
afterEach(() => {
  resetApi()
  clearBody()
})
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel)
const qa = (sel: string) => [...document.body.querySelectorAll<HTMLElement>(sel)]
const ID = '11111111-2222-4333-8444-555555555555'
const node = (purl: string, name: string, version: string, direct: boolean | null, target = false) => ({ purl, name, version, direct, target })
const E = 'pkg:npm/express@4.21.2'
const B = 'pkg:npm/body-parser@1.20.3'
const Q = 'pkg:npm/qs@6.13.0'

describe('chemin d’introduction', () => {
  it('dessine les couches et met en avant le chemin le plus court, puis celui choisi', async () => {
    route('GET', `/api/findings/${ID}/paths`, () => ({
      state: 'ok', scan: { id: 's', number: 12 }, truncated: false, total_paths: 3, unknown_parent: [], version_mismatch: false,
      targets: [node(Q, 'qs', '6.13.0', false, true)],
      nodes: [node(B, 'body-parser', '1.20.3', false), node(E, 'express', '4.21.2', true), node(Q, 'qs', '6.13.0', false, true)],
      paths: [[E, Q], [E, B, Q]],
    }))
    await mountIn(DependencyPath, { props: { findingId: ID, projectName: 'boutique' } })
    await settle()
    expect(bodyText()).toContain('SBOM de l’analyse n° 12')
    expect(bodyText()).toContain('Chemins vers qs : 2. Profondeur du plus court : 2.')
    expect(qa('[data-node]').map(n => n.dataset.node)).toEqual(['root', 'direct', 'dep', 'target'])
    // Le plus court : application → express → qs ; body-parser reste en retrait.
    const lit = () => qa('[data-node][data-lit]').map(n => n.querySelector('text')!.textContent)
    expect(lit()).toEqual(['boutique', 'express', 'qs'])
    const choices = qa('[data-slot="path-choice"]')
    expect(choices.map(c => c.textContent!.replace(/\s+/g, ' ').trim())).toEqual([
      'Le plus court : boutique → express → qs',
      'Chemin 2 : boutique → express → body-parser → qs',
    ])
    expect(choices[0]!.getAttribute('aria-pressed')).toBe('true')
    await click(choices[1]!)
    expect(lit()).toEqual(['boutique', 'express', 'body-parser', 'qs'])
    expect(bodyText()).toContain('Autres chemins non affichés : 1.')
  })

  it('parent inconnu : lien supposé en pointillés, version absente signalée', async () => {
    route('GET', `/api/findings/${ID}/paths`, () => ({
      state: 'ok', scan: { id: 's', number: 12 }, truncated: false, total_paths: 1, version_mismatch: true, unknown_parent: [Q],
      targets: [node(Q, 'qs', '6.13.0', false, true)], nodes: [node(Q, 'qs', '6.13.0', false, true)], paths: [[Q]],
    }))
    await mountIn(DependencyPath, { props: { findingId: ID, projectName: 'boutique' } })
    await settle()
    expect(qa('path[data-assumed]')).toHaveLength(1)
    expect(q('[data-slot="path-choice"]')!.textContent).toContain('parent inconnu dans le SBOM')
    expect(q('[data-slot="paths-version"]')!.textContent).toContain('6.13.0')
  })

  it('sans graphe dans le SBOM : direct ou transitif, et la prochaine analyse', async () => {
    route('GET', `/api/findings/${ID}/paths`, () => ({
      state: 'no-graph', scan: { id: 's', number: 3 }, truncated: false, total_paths: 0,
      targets: [node(Q, 'qs', '6.13.0', false, true)], nodes: [], paths: [],
    }))
    await mountIn(DependencyPath, { props: { findingId: ID, projectName: 'boutique' } })
    await settle()
    expect(q('[data-slot="paths-fallback"]')!.textContent).toContain('qs est une dépendance transitive')
    expect(bodyText()).toContain('la prochaine analyse le relèvera')
    expect(q('svg')).toBeNull()
  })

  it('sans SBOM, sans paquet, ou en échec', async () => {
    route('GET', `/api/findings/${ID}/paths`, () => ({ state: 'no-sbom', scan: null, targets: [], nodes: [], paths: [], total_paths: 0, truncated: false }))
    await mountIn(DependencyPath, { props: { findingId: ID, projectName: 'boutique' } })
    await settle()
    expect(bodyText()).toContain('Aucun SBOM pour ce projet')
    resetApi()
    clearBody()
    route('GET', `/api/findings/${ID}/paths`, () => ({ state: 'no-package', scan: null, targets: [], nodes: [], paths: [], total_paths: 0, truncated: false }))
    await mountIn(DependencyPath, { props: { findingId: ID, projectName: 'boutique' } })
    await settle()
    expect(q('[data-slot="dependency-path"]')).toBeNull()
    resetApi()
    clearBody()
    route('GET', `/api/findings/${ID}/paths`, () => apiFail(500, 'E_INTERNAL'))
    await mountIn(DependencyPath, { props: { findingId: ID, projectName: 'boutique' } })
    await settle()
    expect(bodyText()).toContain('Le graphe de dépendances n’a pas pu être chargé.')
  })
})
