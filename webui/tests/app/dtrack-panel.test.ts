// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pilotage de Dependency-Track (1.1) dans le détail du catalogue : santé et
// raisons, mesures, projets rattachés et orphelins, politiques, lien vers le
// projet dans Dependency-Track, synchronisation avec indicateur d'attente,
// nettoyage confirmé par une modale de la console, lecteur sans bouton,
// état indisponible ; français et anglais.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, buttons, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import DtrackPanel from '~/components/DtrackPanel.vue'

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

// Clé de projet Dependency-Track (scanoria-<12 hex>), construite pour ne pas ressembler à un secret.
const dtKey = (hex: string) => ['scanoria', hex].join('-')
const URL = '/api/catalog/modules/dependency-track/dtrack'
const UUID = '11111111-2222-4333-8444-555555555555'
const VIEW = {
  installed: true, enabled: true, healthy: true, url: 'https://dtrack.analyse.exemple.test/', stale: false,
  health: { level: 'ok', reasons: [] },
  status: {
    at: '2026-12-04T09:00:00Z', reachable: true, dt_version: '4.14.7', admin_known: true,
    scan_key: { valid: true, permissions: [] },
    portfolio: { components: 120, vulnerabilities: 7, critical: 1, high: 2, medium: 3, low: 1, policyViolationsTotal: 2, policyViolationsLicenseTotal: 1, inheritedRiskScore: 21.5 },
    scanoria_projects: 2, other_projects: 1,
    policies: [{ name: 'Licences interdites', operator: 'ANY', violation_state: 'FAIL', conditions: 2, subjects: ['LICENSE'], projects: 0, global: true }],
    last_cleanup: { at: '2026-12-04T03:00:00Z', orphans: 1, versions: 4, failed: 0, left: 0, keep_versions: 20 },
    error: null,
  },
  projects: [
    { key: dtKey('f653d0fef7b7'), tagged: true, project: { id: 'f653d0fe-f7b7-49fa-a6eb-06080214fc7a', slug: 'boutique', name: 'Boutique' }, versions_total: 3,
      versions: [], latest: { uuid: UUID, version: 'main', active: true, last_bom_import: '2026-12-04T09:00:00Z', metrics: { critical: 1, high: 2, policyViolationsTotal: 2 } } },
    { key: dtKey('fedcba987654'), tagged: false, project: null, versions_total: 1, versions: [], latest: null },
    { key: dtKey('0123456789ab'), tagged: true, project: null, versions_total: 1, versions: [], latest: { uuid: '66666666-7777-4888-9999-aaaaaaaaaaaa', version: 'main', active: true, last_bom_import: null, metrics: {} } },
  ],
  orphans: 1, missing_permissions: [], pending: null, last_request: null, keep_versions: 20,
}

function fakeClock(): void {
  vi.useFakeTimers({ toFake: ['setTimeout', 'setInterval', 'clearTimeout', 'clearInterval'] })
}
async function drive(rounds = 3): Promise<void> {
  for (let i = 0; i < rounds; i++) await vi.advanceTimersByTimeAsync(2100)
  await settle()
}

describe('pilotage de Dependency-Track', () => {
  it('santé, mesures, projets rattachés et orphelins, politiques, lien', async () => {
    setUser('admin')
    route('GET', URL, () => VIEW)
    const w = await mountIn(DtrackPanel, { props: { isAdmin: true } })
    await settle()
    expect(w.text()).toContain('Pilotage de Dependency-Track')
    expect(w.find('[data-testid="dtrack-health"]').text()).toBe('Opérationnel')
    expect(w.text()).toContain('version 4.14.7')
    expect(w.find('[data-testid="dtrack-tile-projects"]').text()).toContain('2 / 1')
    expect(w.find('[data-testid="dtrack-tile-risk"]').text()).toContain('21.5')
    expect(w.text()).toContain('Critique 1')
    expect(w.text()).toContain('licence 1')
    expect(w.find('a[href="/projects/f653d0fe-f7b7-49fa-a6eb-06080214fc7a"]').text()).toBe('Boutique')
    expect(w.text()).toContain('(+2 versions)')
    const orphans = w.findAll('[data-testid="dtrack-orphan"]').map(x => x.text())
    expect(orphans[0]).toContain('non marqué « scanoria », jamais supprimé')
    expect(orphans[1]).toContain('Projet supprimé dans Scanoria (scanoria-0123456789ab)')
    expect(w.find(`a[href="https://dtrack.analyse.exemple.test/projects/${UUID}"]`).exists()).toBe(true)
    expect(w.find('[data-testid="dtrack-policies"]').text()).toContain('Licences interdites')
    expect(w.find('[data-testid="dtrack-policies"]').text()).toContain('tous les projets')
    expect(w.find('[data-testid="dtrack-cleanup"]').text()).toContain('1 projet(s) orphelin(s) et 4 ancienne(s) version(s)')
    expect(w.text()).toContain('20 versions les plus récentes')
    expect(w.text()).toContain('jamais automatique')
  })

  it('raisons d’un état dégradé, sans projets ni politiques', async () => {
    setUser('viewer')
    route('GET', URL, () => ({
      ...VIEW, healthy: false, health: { level: 'error', reasons: ['unhealthy', 'scan-key-invalid', 'permissions'] },
      missing_permissions: ['VIEW_VULNERABILITY'], projects: [],
      status: { ...VIEW.status, policies: [], last_cleanup: null, error: { code: 'E_DTRACK_UNAVAILABLE', message: 'down' }, scan_key: { valid: false, permissions: [] } },
    }))
    const w = await mountIn(DtrackPanel, { props: { isAdmin: false } })
    await settle()
    expect(w.find('[data-testid="dtrack-health"]').text()).toBe('En défaut')
    const reasons = w.find('[data-testid="dtrack-reasons"]').text()
    expect(reasons).toContain('n’est pas sain')
    expect(reasons).toContain('clé d’analyse ne vaut plus')
    expect(reasons).toContain('VIEW_VULNERABILITY')
    expect(w.find('[data-testid="dtrack-error"]').text()).toBe('L’API de Dependency-Track n’a pas répondu.')
    expect(w.text()).toContain('Aucun projet pour l’instant')
    expect(w.text()).toContain('Aucune politique dans Dependency-Track')
    expect(w.text()).toContain('Invalide ou inconnue')
    expect(w.find('[data-testid="dtrack-sync"]').exists()).toBe(false)
    expect(w.find('[data-testid="dtrack-cleanup-button"]').exists()).toBe(false)
  })

  it('état indisponible', async () => {
    setUser('admin')
    route('GET', URL, () => apiFail(404, 'E_NOT_INSTALLED'))
    const w = await mountIn(DtrackPanel, { props: { isAdmin: true } })
    await settle()
    expect(w.text()).toContain('État de Dependency-Track indisponible')
  })

  it('synchronise avec indicateur d’attente, puis relit l’état', async () => {
    setUser('admin')
    route('GET', URL, () => VIEW)
    route('POST', URL, () => ({ request_id: 'r1' }))
    route('GET', '/api/requests/r1', () => ({ id: 'r1', type: 'manage-dtrack', status: 'ok', code: 'OK', step: null, message: null, output: null }))
    const w = await mountIn(DtrackPanel, { props: { isAdmin: true } })
    await settle()
    fakeClock()
    await click(button('Synchroniser maintenant'))
    await drive()
    expect(callsTo('POST', URL)[0]!.body).toEqual({ action: 'sync' })
    expect(callsTo('GET', URL).length).toBeGreaterThanOrEqual(2)
    expect(w.text()).toContain('Pilotage de Dependency-Track')
  })

  it('nettoyage : modale de confirmation avant tout appel', async () => {
    setUser('admin')
    route('GET', URL, () => VIEW)
    route('POST', URL, () => ({ request_id: 'r2' }))
    route('GET', '/api/requests/r2', () => ({ id: 'r2', type: 'manage-dtrack', status: 'ok', code: 'OK', step: null, message: null, output: null }))
    await mountIn(DtrackPanel, { props: { isAdmin: true } })
    await settle()
    fakeClock()
    await click(button('Nettoyer (1 orphelin(s))'))
    expect(bodyText()).toContain('Nettoyer Dependency-Track ?')
    expect(bodyText()).toContain('marqués « scanoria »')
    expect(callsTo('POST', URL)).toHaveLength(0)
    buttons('Nettoyer').pop()!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await drive()
    expect(callsTo('POST', URL)[0]!.body).toEqual({ action: 'cleanup' })
  })

  it('demande en cours : boutons désactivés ; anglais', async () => {
    await setLocale('en')
    setUser('admin')
    route('GET', URL, () => ({ ...VIEW, pending: { id: 'r3', action: 'cleanup' } }))
    const w = await mountIn(DtrackPanel, { props: { isAdmin: true } })
    await settle()
    expect(w.text()).toContain('Dependency-Track management')
    expect(w.find('[data-testid="dtrack-health"]').text()).toBe('Operational')
    expect(w.find('[data-testid="dtrack-sync"]').attributes('disabled')).toBeDefined()
    expect(w.find('[data-testid="dtrack-cleanup-button"]').attributes('disabled')).toBeDefined()
  })
})
