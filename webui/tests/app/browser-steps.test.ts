// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.43 : actions du navigateur confiné sur la page d'une analyse (journal
// par étape, origine, refus, captures en vignettes et visionneuse), réservées
// aux opérateurs ; rien sans navigateur ni pour un lecteur.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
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
  { t: '2026-12-12T10:00:01.000Z', action: 'fill', ok: false, path: '/login', origin: 'probe', kind: 'xss', target: 'input « q »', value: '"\'><img src=x onerror=alert(\'SCNR1\')>', error: 'refus' },
  { t: '2026-12-12T10:00:02.000Z', action: 'click', ok: true, path: '/compte', origin: 'model', shot: '0002.jpg', kind: 'model', note: 'tester le compte', dialog: 'alert: SCNR1' },
  { action: 'http', ok: true, path: '/compte', origin: 'probe', kind: 'redirect', method: 'GET', url: '/aller?next=https://exemple.test/', status: 302 },
]

describe('Analyse > actions du navigateur', () => {
  it('opérateur : journal, refus, vignettes et visionneuse', async () => {
    setUser('operator')
    route('GET', `/api/scans/${SCAN}/browser`, () => ({ modules: [{ module_id: 'browser-agent', steps }, { module_id: 'vide', steps: [] }] }))
    await mountIn(BrowserSteps, { props: { scanId: SCAN } })
    await settle()
    expect(document.body.querySelectorAll('[data-testid="browser-steps"]')).toHaveLength(1)
    expect(document.body.querySelectorAll('[data-browser-step]')).toHaveLength(4)
    const text = bodyText()
    expect(text).toContain('browser-agent')
    expect(text).toContain('/compte')
    // 1.1.44 : détail de l'étape, rendu comme du texte (charge d'une sonde jamais interprétée).
    expect(text).toContain('Sonde XSS')
    expect(text).toContain('input « q »')
    expect(document.body.querySelector('[data-browser-value] code')!.textContent).toBe('"\'><img src=x onerror=alert(\'SCNR1\')>')
    expect(document.body.querySelector('[data-browser-detail] img')).toBeNull()
    expect(text).toContain('Raison du modèle : « tester le compte »')
    expect(text).toContain('Boîte de dialogue relevée : alert: SCNR1')
    expect(document.body.querySelector('[data-browser-url]')!.textContent!.replace(/\s+/g, ' ').trim()).toBe('GET /aller?next=https://exemple.test/')
    expect(text).toContain('HTTP 302')
    expect(text).toContain('Sonde redirection ouverte')
    expect(text).toContain('refus')
    const shots = document.body.querySelectorAll<HTMLButtonElement>('[data-browser-shot]')
    expect(shots).toHaveLength(2)
    expect(shots[0]!.querySelector('img')!.getAttribute('src')).toBe(`/api/scans/${SCAN}/modules/browser-agent/shots/0001.jpg`)
    await click(shots[1]!)
    await settle()
    const viewer = () => document.body.querySelector('[data-browser-viewer] img')!.getAttribute('src')
    expect(viewer()).toContain('0002.jpg')
    expect(document.body.querySelector('[data-browser-viewer] [data-browser-note]')!.textContent).toContain('tester le compte')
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

  it('1.1.45 : en direct pendant l’analyse, relu toutes les 3 s, puis relevé final', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      setUser('operator')
      let n = 0
      route('GET', `/api/scans/${SCAN}/browser`, () => {
        n++
        return n < 3
          ? { live: true, modules: [{ module_id: 'browser-agent', updated: '2026-12-12T10:00:05Z', steps: steps.slice(0, n) }] }
          : { live: false, modules: [{ module_id: 'browser-agent', steps }] }
      })
      const w = await mountIn(BrowserSteps, { props: { scanId: SCAN, live: true } })
      await settle()
      expect(document.body.querySelector('[data-browser-live]')).not.toBeNull()
      expect(document.body.querySelector('[data-browser-live-view] img')!.getAttribute('src')).toContain('0001.jpg')
      expect(document.body.querySelectorAll('[data-browser-step]')).toHaveLength(1)
      await vi.advanceTimersByTimeAsync(3000)
      await settle()
      expect(document.body.querySelectorAll('[data-browser-step]')).toHaveLength(2)
      expect(bodyText()).toContain('Sonde XSS')
      await w.setProps({ live: false })
      await settle()
      expect(document.body.querySelector('[data-browser-live]')).toBeNull()
      expect(document.body.querySelectorAll('[data-browser-step]')).toHaveLength(4)
      await vi.advanceTimersByTimeAsync(9000)
      await settle()
      expect(callsTo('GET', `/api/scans/${SCAN}/browser`)).toHaveLength(3)
    }
    finally {
      vi.useRealTimers()
    }
  })
})
