// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tableau de bord (Système et TLS sont servis par la console React,
// tests/ui/system.test.tsx) : actions
// réservées aux administrateurs, modales de confirmation de la console,
// indicateurs d'attente pendant les demandes au service root.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import {
  button, buttons, callsTo, clearBody, click, mountIn, resetApi, route, sampleState, setLocale, settle, setUser,
} from './helpers'
import DashboardPage from '~/pages/index.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
})
afterEach(() => {
  vi.useRealTimers()
  resetApi()
  clearBody()
})

/** Demande au service root : dépôt puis résultat final au premier suivi. */
function helperRoute(path: string, id: string, final: Record<string, unknown> = { status: 'ok', code: 'OK' }) {
  route('POST', path, () => ({ request_id: id }))
  route('GET', `/api/requests/${id}`, () => ({ id, type: 'x', step: null, message: null, output: null, ...final }))
}

/** Fait avancer le suivi (sondage toutes les 2 s) de quelques tours. */
async function drive(rounds = 3): Promise<void> {
  for (let i = 0; i < rounds; i++) await vi.advanceTimersByTimeAsync(2100)
  await settle()
}

describe('tableau de bord', () => {
  it('santé : services, disques, TLS, pare-feu, mise à jour, sans action pour un lecteur', async () => {
    setUser('viewer')
    route('GET', '/api/state', () => sampleState({
      update: { available: true, latest_version: '0.2.0', last_check_at: '2026-11-23T07:00:00Z' },
      helper: { busy: true, current: { id: 'r', type: 'apply-update', step: 'download', started_at: '2026-11-23T08:00:00Z' } },
    }))
    const w = await mountIn(DashboardPage)
    await settle()
    const text = w.text()
    expect(text).toContain('analyse.exemple.test')
    expect(text).toContain('4 vCPU, 8192 Mo')
    expect(text).toContain('actif')
    expect(text).toContain('en échec')
    expect(text).toContain('démarrage')
    expect(text).toContain('2 Go libres sur 40 Go')
    expect(text).toContain('Règles chargées')
    expect(text).toContain('Version 0.2.0 disponible')
    expect(text).toContain('Service système occupé : apply-update')
    expect(text).toContain('téléchargement')
    expect(text).toContain('Jamais lancés')
    expect(buttons('Lancer les tests')).toHaveLength(0)
  })

  it('administrateur : tests de fumée avec indicateur d’attente puis état rafraîchi', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'setInterval', 'clearTimeout', 'clearInterval'] })
    setUser('admin')
    let n = 0
    route('GET', '/api/state', () => {
      n += 1
      return sampleState({ tls: { not_after: new Date(Date.now() + 5 * 86_400_000).toISOString() } })
    })
    helperRoute('/api/system/selftest', 'st1')
    const w = await mountIn(DashboardPage)
    await settle()
    expect(w.text()).toContain('À jour')
    await click(button('Lancer les tests'))
    expect(w.find('[role="status"]').exists()).toBe(true)
    await drive()
    expect(callsTo('POST', '/api/system/selftest')[0]!.body).toEqual({ quick: true })
    expect(w.find('[role="status"]').exists()).toBe(false)
    expect(n).toBeGreaterThanOrEqual(2)
    expect(toastAdd).toHaveBeenLastCalledWith(expect.objectContaining({ title: 'Terminé avec succès.' }))
  })

  it('anglais, état indisponible : alerte et aucun détail', async () => {
    await setLocale('en')
    setUser('viewer')
    route('GET', '/api/state', () => ({ available: false, reason: 'missing', state: null, console_version: '0.1.0' }))
    const w = await mountIn(DashboardPage)
    await settle()
    expect(w.text()).toContain('Dashboard')
    expect(w.text()).not.toContain('Services')
    await click(button('Refresh'))
    expect(callsTo('GET', '/api/state').length).toBeGreaterThanOrEqual(2)
  })

  it('selftest passé, certificat expiré', async () => {
    setUser('viewer')
    const st = sampleState({ tls: { not_after: '2020-01-01T00:00:00Z' } })
    st.state!.selftest = { status: 'warn', finished_at: '2026-11-23T08:00:00Z' }
    route('GET', '/api/state', () => st)
    const w = await mountIn(DashboardPage)
    await settle()
    expect(w.text()).toContain('avertissement')
    expect(w.text()).toContain('Dernier passage le')
  })
})
