// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins d'attaque dans la fiche d'un résultat (P2, 1.2) : route d'entrée,
// garde vue ou non, fichiers traversés jusqu'au résultat ou au composant,
// aucun chemin, graphe absent, échec de chargement, anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import CriticalAttackPaths from '~/components/critical/AttackPaths.vue'

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const path = '/api/findings/f1/attack-paths'
const entry = (over: Record<string, unknown> = {}) => ({ method: 'GET', route: '/items', file: 'api/app.py', line: 12, framework: 'flask', auth: 'not-seen', others: 0, ...over })

describe('chemins d\'attaque', () => {
  it('affiche la route, la garde et la suite des fichiers', async () => {
    route('GET', path, () => ({
      scan_id: 's1',
      coverage: { graph: true, entries: 4, truncated: false },
      paths: [
        { rank: 0, kind: 'sink', entry: entry(), chain: ['api/app.py', 'api/store.py'], target: 'api/store.py' },
        { rank: 1, kind: 'dependency', entry: entry({ route: '/admin', auth: 'seen' }), chain: ['api/admin.py'], target: 'lodash' },
        { rank: 2, kind: 'sink', entry: entry({ route: '/x', auth: null }), chain: ['api/x.py'], target: 'api/x.py' },
      ],
    }))
    const w = await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    const text = bodyText()
    expect(text).toContain('Chemins d’attaque')
    expect(text).toContain('/items')
    expect(text).toContain('api/app.py:12')
    expect(text).toContain('api/store.py')
    expect(text).toContain('lodash')
    expect(text).toContain('Aucune garde vue dans le fichier')
    expect(text).toContain('Garde d’authentification vue')
    expect(text).toContain('Garde inconnue')
    expect(text).toContain('Présomption statique')
    expect(w.findAll('[data-slot="attack-path"]')).toHaveLength(3)
    expect(w.find('[data-auth="not-seen"]').exists()).toBe(true)
  })

  it('aucun chemin, graphe des imports absent', async () => {
    route('GET', path, () => ({ scan_id: 's1', coverage: { graph: false, entries: 3, truncated: false }, paths: [] }))
    const w = await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    expect(bodyText()).toContain('Aucune des 3 routes relevées')
    expect(w.find('[data-slot="attack-paths-nograph"]').exists()).toBe(true)
  })

  it('index incomplets signalés', async () => {
    route('GET', path, () => ({ scan_id: 's1', coverage: { graph: true, entries: 1, truncated: true }, paths: [] }))
    await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    expect(bodyText()).toContain('Index incomplets')
  })

  it('masqué sans calcul pour l’analyse', async () => {
    route('GET', path, () => ({ scan_id: null, coverage: null, paths: [] }))
    const w = await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    expect(w.find('[data-slot="attack-paths"]').exists()).toBe(false)
  })

  it('échec de chargement', async () => {
    route('GET', path, () => apiFail(500, 'E_INTERNAL'))
    await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    expect(bodyText()).toContain('Chemins d’attaque indisponibles')
  })

  it('en anglais', async () => {
    await setLocale('en')
    route('GET', path, () => ({ scan_id: 's1', coverage: { graph: true, entries: 1, truncated: false }, paths: [{ rank: 0, kind: 'sink', entry: entry(), chain: ['a.py'], target: 'a.py' }] }))
    await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    expect(bodyText()).toContain('Attack paths')
    expect(bodyText()).toContain('No guard seen in the file')
  })

  it('P3 : chaînes toxiques du résultat, avec leur preuve, même sans calcul des chemins', async () => {
    route('GET', path, () => ({
      scan_id: 's1',
      coverage: null,
      paths: [],
      chains: [{ chain: 'C4', evidence: { zones: ['Z6', 'Z7'], vide: null } }],
    }))
    const w = await mountIn(CriticalAttackPaths, { props: { findingId: 'f1' } })
    await settle()
    const text = bodyText()
    expect(text).toContain('Secret de livraison')
    expect(text).toContain('zones : Z6, Z7')
    expect(text).not.toContain('vide')
    expect(w.findAll('[data-chain="C4"]')).toHaveLength(1)
    expect(w.findAll('[data-slot="attack-path"]')).toHaveLength(0)
    expect(text).not.toContain('Aucune des')
  })
})
