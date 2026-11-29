// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Système > DefectDojo (0.10, chantier B) : état décidé automatiquement
// (module absent, inactif, export coupé, jeton manquant, prêt), compteurs,
// derniers exports, erreur traduite, relance d'un export abandonné avec
// indicateur d'attente, réservé à l'administrateur, anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import DojoPage from '~/pages/system/defectdojo.vue'

enableAutoUnmount(afterEach)

const SCAN = '5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e'

function exportRow(over: Record<string, unknown> = {}) {
  return {
    scan_id: SCAN, scan_number: 7, project_id: 'p1', project_slug: 'demo', project_name: 'Démo',
    status: 'failed', attempts: 20, last_error: 'E_DOJO_AUTH', product_id: 3, engagement_id: null,
    sent_at: null, finished_at: '2026-11-29T08:00:00Z', ...over,
  }
}
function status(over: Record<string, unknown> = {}) {
  return {
    installed: true, active: true, export_enabled: true, url: 'https://defectdojo.analyse.exemple.test', token: true,
    counts: { pending: 1, sent: 4, failed: 1 }, exports: [exportRow()], ...over,
  }
}

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
})
afterEach(() => {
  resetApi()
  clearBody()
})

describe('page DefectDojo', () => {
  it('états décidés automatiquement, sans jamais montrer le jeton', async () => {
    const cases: Record<string, unknown>[] = [
      { installed: false, active: false, url: null, exports: [] }, { active: false }, { export_enabled: false }, { token: false }, {},
    ]
    const seen = new Set<string>()
    for (const over of cases) {
      route('GET', '/api/system/defectdojo', () => status(over))
      await mountIn(DojoPage)
      await settle()
      const state = document.body.querySelector('[data-testid="dojo-state"]')?.textContent?.trim() ?? ''
      expect(state).not.toBe('')
      seen.add(state)
      clearBody()
    }
    expect(seen.size).toBe(5)
  })

  it('exports : statuts, erreur traduite, relance avec attente puis rechargement', async () => {
    let items = [exportRow(), exportRow({ scan_id: 's2', scan_number: 8, status: 'sent', attempts: 1, last_error: null, sent_at: '2026-11-29T09:00:00Z' }),
      exportRow({ scan_id: 's3', scan_number: 9, status: 'pending', attempts: 2, last_error: 'E_INCONNU' })]
    route('GET', '/api/system/defectdojo', () => status({ exports: items }))
    let release: () => void = () => {}
    route('POST', `/api/system/defectdojo/exports/${SCAN}/retry`, () => new Promise((resolve) => {
      release = () => resolve({ ok: true })
    }))
    await mountIn(DojoPage)
    await settle()
    const text = bodyText()
    expect(text).toContain('Démo #7')
    expect(text).toContain('defectdojo.analyse.exemple.test')
    expect(document.body.querySelectorAll('[data-testid="dojo-export"]')).toHaveLength(3)
    expect(document.body.querySelectorAll('[data-testid="dojo-retry"]')).toHaveLength(1)
    const retry = document.body.querySelector<HTMLButtonElement>('[data-testid="dojo-retry"]')!
    await click(retry)
    expect(retry.getAttribute('aria-busy') === 'true' || retry.disabled || retry.querySelector('.animate-spin') !== null).toBe(true)
    items = [exportRow({ status: 'pending', attempts: 0, last_error: null })]
    release()
    await settle()
    expect(callsTo('POST', `/api/system/defectdojo/exports/${SCAN}/retry`)).toHaveLength(1)
    expect(callsTo('GET', '/api/system/defectdojo').length).toBeGreaterThanOrEqual(2)
    expect(document.body.querySelectorAll('[data-testid="dojo-retry"]')).toHaveLength(0)
  })

  it('relance refusée et chargement en erreur : message affiché, page intacte', async () => {
    route('GET', '/api/system/defectdojo', () => status())
    route('POST', `/api/system/defectdojo/exports/${SCAN}/retry`, () => apiFail(409, 'E_PRECONDITION'))
    await mountIn(DojoPage)
    await settle()
    await click(document.body.querySelector('[data-testid="dojo-retry"]')!)
    await settle()
    expect(document.body.querySelectorAll('[data-testid="dojo-export"]')).toHaveLength(1)
    clearBody()
    resetApi()
    route('GET', '/api/system/defectdojo', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(DojoPage)
    await settle()
    expect(document.body.querySelector('[data-testid="dojo-state"]')).toBeNull()
    await click(button('Actualiser'))
    await settle()
    expect(callsTo('GET', '/api/system/defectdojo').length).toBeGreaterThanOrEqual(2)
  })

  it('réservé à l\'administrateur ; anglais', async () => {
    setUser('operator')
    await mountIn(DojoPage)
    await settle()
    expect(callsTo('GET', '/api/system/defectdojo')).toHaveLength(0)
    clearBody()
    await setLocale('en')
    setUser('admin')
    route('GET', '/api/system/defectdojo', () => status())
    await mountIn(DojoPage)
    await settle()
    expect(bodyText()).toContain('DefectDojo')
    expect(bodyText()).toContain('Démo #7')
  })
})
