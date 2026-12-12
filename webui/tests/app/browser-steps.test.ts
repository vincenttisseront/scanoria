// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.43 : actions du navigateur confiné sur la page d'une analyse (journal
// par étape, origine, refus, captures en vignettes et visionneuse), réservées
// aux opérateurs ; rien sans navigateur ni pour un lecteur.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import BrowserSteps from '~/components/scans/BrowserSteps.vue'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const SCAN = '8b2d4f6a-1c3e-4a5b-8c7d-9e0f1a2b3c4d'
const steps = [
  { t: '2026-12-12T10:00:00.000Z', action: 'goto', ok: true, path: '/', origin: 'explore', shot: '0001.jpg' },
  { t: '2026-12-12T10:00:01.000Z', action: 'fill', ok: false, path: '/login', origin: 'probe' },
  { t: '2026-12-12T10:00:02.000Z', action: 'click', ok: true, path: '/compte', origin: 'model', shot: '0002.jpg' },
]

describe('Analyse > actions du navigateur', () => {
  it('opérateur : journal, refus, vignettes et visionneuse', async () => {
    setUser('operator')
    route('GET', `/api/scans/${SCAN}/browser`, () => ({ modules: [{ module_id: 'browser-agent', steps }, { module_id: 'vide', steps: [] }] }))
    await mountIn(BrowserSteps, { props: { scanId: SCAN } })
    await settle()
    expect(document.body.querySelectorAll('[data-testid="browser-steps"]')).toHaveLength(1)
    expect(document.body.querySelectorAll('[data-browser-step]')).toHaveLength(3)
    const text = bodyText()
    expect(text).toContain('browser-agent')
    expect(text).toContain('/compte')
    const shots = document.body.querySelectorAll<HTMLButtonElement>('[data-browser-shot]')
    expect(shots).toHaveLength(2)
    expect(shots[0]!.querySelector('img')!.getAttribute('src')).toBe(`/api/scans/${SCAN}/modules/browser-agent/shots/0001.jpg`)
    await click(shots[1]!)
    await settle()
    const viewer = () => document.body.querySelector('[data-browser-viewer] img')!.getAttribute('src')
    expect(viewer()).toContain('0002.jpg')
    await click(button('Suivante'))
    await settle()
    expect(viewer()).toContain('0001.jpg')
    await click(button('Précédente'))
    await settle()
    expect(viewer()).toContain('0002.jpg')
  })

  it('lecteur : aucun appel ; analyse sans navigateur ou erreur : rien', async () => {
    setUser('viewer')
    await mountIn(BrowserSteps, { props: { scanId: SCAN } })
    await settle()
    expect(callsTo('GET', `/api/scans/${SCAN}/browser`)).toHaveLength(0)
    expect(document.body.querySelector('[data-testid="browser-steps"]')).toBeNull()
    clearBody()
    setUser('operator')
    route('GET', `/api/scans/${SCAN}/browser`, () => ({ modules: [] }))
    await mountIn(BrowserSteps, { props: { scanId: SCAN } })
    await settle()
    expect(document.body.querySelector('[data-testid="browser-steps"]')).toBeNull()
  })
})
