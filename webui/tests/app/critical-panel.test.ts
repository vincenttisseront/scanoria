// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Onglet « Chemin critique » d'un projet (P1, P3) : zones, couverture,
// chaînes toxiques et résultats porteurs d'une chaîne ; vue vide.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ProjectPanel from '~/components/critical/ProjectPanel.vue'

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const url = '/api/projects/p1/critical'
const counts = { Z1: 1, Z2: 1, Z3: 0, Z4: 0, Z5: 0, Z6: 1, Z7: 0, Z8: 0 }

describe('chemin critique du projet', () => {
  it('montre les chaînes toxiques et les résultats qui les portent', async () => {
    route('GET', url, () => ({
      run: {
        scan_id: 's1', scan_number: 7, commit_sha: 'a'.repeat(40), computed_at: '2026-12-12T10:00:00Z', truncated: false, counts,
        coverage: { tree_listed: true, surface: true, reach: false, reach_truncated: false, reach_languages: [], config_rejected: 0 },
      },
      zones: [{ zone: 'Z2', count: 1, items: [{ path: 'src/auth.py', purl: null, signal: 'path:auth', source: 'auto' }] }],
      chains: [{ chain: 'C3', count: 2 }, { chain: 'C4', count: 1 }],
      findings: [
        { id: 'f1', title: 'Injection SQL', severity: 'high', category: 'sast', path: 'api/store.py', score: 2, zones: ['Z4'], chains: ['C3'] },
        { id: 'f2', title: 'Sans chaîne', severity: 'medium', category: 'sast', path: null, score: null, zones: [], chains: [] },
      ],
    }))
    const w = await mountIn(ProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    const text = bodyText()
    expect(text).toContain('Chaînes toxiques')
    expect(text).toContain('C3 ×2')
    expect(text).toContain('Injection exposée')
    expect(text).toContain('Secret de livraison')
    expect(w.findAll('[data-testid="critical-chains"] [data-chain]')).toHaveLength(2)
    expect(text).toContain('Injection SQL')
    expect(w.findAll('[data-testid="critical-finding"]')).toHaveLength(2)
  })

  it('sans chaîne : section absente ; sans calcul : vue vide', async () => {
    route('GET', url, () => ({ run: null, zones: [], chains: [], findings: [] }))
    const w = await mountIn(ProjectPanel, { props: { projectId: 'p1' } })
    await settle()
    expect(w.find('[data-testid="critical-chains"]').exists()).toBe(false)
    expect(w.find('[data-testid="critical-empty"]').exists()).toBe(true)
  })
})
