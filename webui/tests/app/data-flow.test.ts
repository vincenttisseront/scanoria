// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.1 (Q1) : chemin de la donnée dans la fiche d'un résultat.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, click, mountIn, setLocale, settle } from './helpers'
import DataFlow from '~/components/findings/DataFlow.vue'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(clearBody)
const items = () => [...document.body.querySelectorAll('[data-testid="data-flow"] li')].map(e => e.textContent!.replace(/\s+/g, ' ').trim())

describe('chemin de la donnée', () => {
  it('étapes de l’entrée au point dangereux, chemin écrit à chaque changement de fichier, code jamais interprété', async () => {
    await mountIn(DataFlow, { props: { steps: [
      { kind: 'source', path: 'app/routes.py', line: 12, snippet: 'nom = request.args["nom"]' },
      { kind: 'call', path: 'app/routes.py', line: 14, snippet: 'lire(nom)' },
      { kind: 'step', path: 'app/store.py', line: 5, snippet: '<img src=x onerror=alert(1)>' },
      { kind: 'sink', path: 'app/store.py', line: 6, snippet: '' },
    ] } })
    await settle()
    expect(items()).toEqual([
      'Entréeapp/routes.py:12nom = request.args["nom"]', 'Appelligne 14lire(nom)',
      'Passageapp/store.py:5<img src=x onerror=alert(1)>', 'Point dangereuxligne 6',
    ])
    expect(bodyText()).toContain('Passe par 2 fichiers.')
    expect(document.body.querySelector('[data-testid="data-flow"] img')).toBeNull()
  })

  it('chemin long replié au milieu, déplié à la demande', async () => {
    await mountIn(DataFlow, { props: { steps: Array.from({ length: 12 }, (_, i) => ({ kind: i === 0 ? 'source' as const : i === 11 ? 'sink' as const : 'step' as const, path: 'a.ts', line: i + 1, snippet: `v${i}` })) } })
    await settle()
    expect(items()).toHaveLength(7)
    expect(bodyText()).toContain('Afficher 6 étapes intermédiaires')
    expect(bodyText()).not.toContain('Passe par')
    await click(document.body.querySelector('[data-testid="data-flow"] button')!)
    expect(items()).toHaveLength(12)
  })
})
