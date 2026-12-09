// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page « Mises à jour des modules » : changements et risque affichés, lecteur
// sans action, mise à jour confirmée (licence à accepter), « tout mettre à
// jour » arrêté au premier échec, vérification du catalogue, bases.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, button, buttons, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ModuleUpdatesPage from '~/pages/catalog/updates.vue'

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

const D1 = `sha256:${'1'.repeat(64)}`
const D2 = `sha256:${'2'.repeat(64)}`
const base = {
  status: 'healthy', enabled: true, origin: 'official', in_catalog: true, busy: null, last_error: null, last_backup: null,
  upstream: null, warnings: [], risk_reasons: [], licenses_to_accept: [], blockers: [], notes: null,
}
const gitleaks = {
  ...base, id: 'gitleaks', name: 'gitleaks', type: 'scanner',
  installed: { version: '8.27.0', digest: D1 }, available: { version: '8.28.0', digest: D2 },
  changes: [{ kind: 'version', from: '8.27.0', to: '8.28.0', level: 'minor' }, { kind: 'image', from: D1, to: D2 }],
  risk: 'low',
}
const sonar = {
  ...base, id: 'sonarqube', name: 'SonarQube', type: 'service',
  installed: { version: '25.10.0', digest: D1 }, available: { version: '26.1.0', digest: D2 },
  changes: [{ kind: 'version', from: '25.10.0', to: '26.1.0', level: 'major' }, { kind: 'sysctl', key: 'vm.max_map_count', from: '262144', to: '524288' }, { kind: 'data' }],
  risk: 'high', risk_reasons: ['notes', 'major', 'system', 'data'],
  notes: { risk: 'medium', summary: { fr: 'Nouvelle version LTA.', en: 'New LTA release.' }, breaking: true, url: 'https://exemple.test/notes' },
  licenses_to_accept: ['sonarqube'],
  last_backup: { created_at: '2026-12-01T02:00:00Z', module_version: '25.10.0' },
}
const trivy = {
  ...base, id: 'trivy', name: 'Trivy', type: 'scanner', status: 'failed',
  installed: { version: '0.66.0', digest: D1 }, available: { version: '0.67.2', digest: D2 },
  changes: [{ kind: 'requires', added: ['trivy-db'], removed: [] }, { kind: 'resources', key: 'min_ram_mb', from: 512, to: 1024 }],
  risk: 'medium', blockers: [{ code: 'E_PRECONDITION', module: 'trivy', other: 'failed' }],
}
const osv = { ...base, id: 'osv-scanner', name: 'OSV-Scanner', type: 'scanner', installed: { version: '2.2.0', digest: D1 }, available: null, changes: [], risk: null }
const old = { ...osv, id: 'ancien', name: 'ancien', in_catalog: false, installed: { version: '1.0.0', digest: null } }
const drifted = { ...osv, id: 'shellcheck', name: 'ShellCheck', digest_drift: true }

function view(patch: Record<string, unknown> = {}) {
  return {
    index: { available: true, version: 41, generated_at: '2026-12-04T06:00:00Z' },
    state_available: true,
    count: 3,
    ready: ['gitleaks', 'sonarqube'],
    modules: [gitleaks, sonar, trivy, osv, old, drifted],
    feeds: [
      { id: 'trivy-db', updated_at: new Date(Date.now() - 2 * 86_400_000).toISOString(), size_mb: 12, status: 'ok', error: null },
      { id: 'osv-db', updated_at: null, size_mb: null, status: 'missing', error: null },
    ],
    operations: [],
    ...patch,
  }
}

function helperRoute(path: string, id: string, final: Record<string, unknown> = { status: 'ok', code: 'OK' }) {
  route('POST', path, () => ({ request_id: id }))
  route('GET', `/api/requests/${id}`, () => ({ id, type: 'x', step: null, message: null, output: null, ...final }))
}

async function drive(rounds = 3): Promise<void> {
  for (let i = 0; i < rounds; i++) await vi.advanceTimersByTimeAsync(2100)
  await settle()
}
const fakeClock = () => vi.useFakeTimers({ toFake: ['setTimeout', 'setInterval', 'clearTimeout', 'clearInterval'] })

describe('mises à jour des modules', () => {
  it('lecteur : changements, risque, notes, bases ; aucune action', async () => {
    setUser('viewer')
    route('GET', '/api/catalog/updates', () => view())
    await mountIn(ModuleUpdatesPage)
    await settle()
    const txt = bodyText()
    expect(txt).toContain('Catalogue signé n° 41')
    expect(txt).toContain('Mises à jour disponibles (3)')
    expect(txt).toContain('8.27.0 → 8.28.0')
    expect(txt).toContain('Version 8.27.0 → 8.28.0 (version mineure)')
    expect(txt).toContain(`Image ${D1.slice(0, 19)}… → ${D2.slice(0, 19)}…`)
    expect(txt).toContain('Risque élevé')
    expect(txt).toContain('Rupture annoncée')
    expect(txt).toContain('Nouvelle version LTA.')
    expect(txt).toContain('Réglage noyau vm.max_map_count : 262144 → 524288')
    expect(txt).toContain('Risque estimé d’après : notes du catalogue, version majeure, réglage système modifié, données migrées.')
    expect(txt).toContain('Dernière sauvegarde')
    expect(txt).toContain('Modules requis : ajoutés trivy-db, retirés aucun')
    expect(txt).toContain('Besoin en mémoire (Mo) 512 → 1024')
    expect(txt).toContain('n’est pas dans un état stable')
    expect(txt).toContain('Absent du catalogue')
    expect(txt).toContain('Empreinte différente du catalogue à version égale')
    expect(txt).toContain('jamais téléchargée')
    expect(txt).toContain('mise à jour il y a 2 j')
    expect(buttons('Mettre à jour')).toHaveLength(0)
    expect(buttons('Vérifier maintenant')).toHaveLength(0)
  })

  it('même version, variante avec branches/PR : jamais « x → x »', async () => {
    setUser('viewer')
    const variant = {
      ...base, id: 'sonarqube', name: 'SonarQube Community Build', type: 'service',
      installed: { version: '26.11.0.134175', digest: D1 },
      available: { version: '26.11.0.134175', digest: D2, variant: { feature: 'branches', version: '26.11.0' } },
      changes: [{ kind: 'variant', feature: 'branches', version: '26.11.0', from: D1, to: D2 }, { kind: 'data', variant: true }],
      risk: 'medium', risk_reasons: ['variant'],
    }
    route('GET', '/api/catalog/updates', () => view({ count: 1, ready: ['sonarqube'], modules: [variant] }))
    await mountIn(ModuleUpdatesPage)
    await settle()
    const txt = bodyText()
    expect(txt).not.toContain('26.11.0.134175 → 26.11.0.134175')
    expect(txt).toContain('26.11.0.134175 : même version, avec l’analyse des branches et des PR')
    expect(txt).toContain(`nouvelle image qui ajoute l’analyse des branches et des PR (plugin 26.11.0, désormais compatible) : ${D1.slice(0, 19)}… → ${D2.slice(0, 19)}…`)
    expect(txt).toContain('même version, donc rien à migrer')
    expect(txt).toContain('Risque estimé d’après : image d’un service changée.')
  })

  it('tout à jour, index absent, anglais', async () => {
    await setLocale('en')
    setUser('admin')
    route('GET', '/api/catalog/updates', () => view({ index: { available: false, version: null, generated_at: null }, count: 0, ready: [], modules: [osv], feeds: [] }))
    await mountIn(ModuleUpdatesPage)
    await settle()
    expect(bodyText()).toContain('No verified catalogue')
    expect(bodyText()).toContain('All installed modules are up to date.')
    expect(buttons('Update all (0)')).toHaveLength(0)
  })

  it('mise à jour d’un service : licence à accepter, version envoyée, liste relue', async () => {
    setUser('admin')
    route('GET', '/api/catalog/updates', () => view())
    helperRoute('/api/catalog/modules/sonarqube/update', 'u1')
    await mountIn(ModuleUpdatesPage)
    await settle()
    fakeClock()
    const row = document.body.querySelector('[data-module="sonarqube"]')!
    await click(row.querySelector('button')!)
    expect(bodyText()).toContain('Mettre à jour SonarQube vers 26.1.0')
    expect(bodyText()).toContain('Le module est sauvegardé')
    const confirm = button('Mettre à jour')
    expect(confirm.disabled).toBe(true)
    const ack = Array.from(document.body.querySelectorAll('[role="checkbox"], input[type="checkbox"]')).pop() as HTMLElement
    await click(ack)
    expect(button('Mettre à jour').disabled).toBe(false)
    button('Mettre à jour').dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await drive()
    expect(callsTo('POST', '/api/catalog/modules/sonarqube/update')[0]!.body).toEqual({ version: '26.1.0', accept_licenses: ['sonarqube'] })
    expect(callsTo('GET', '/api/catalog/updates').length).toBeGreaterThanOrEqual(2)
  })

  it('tout mettre à jour : modules prêts sans licence à accepter, arrêt au premier échec', async () => {
    setUser('admin')
    const second = { ...gitleaks, id: 'shellcheck', name: 'ShellCheck' }
    route('GET', '/api/catalog/updates', () => view({ ready: ['gitleaks', 'shellcheck', 'sonarqube'], modules: [gitleaks, second, sonar] }))
    helperRoute('/api/catalog/modules/gitleaks/update', 'g1', { status: 'error', code: 'E_HEALTH_ROLLED_BACK' })
    helperRoute('/api/catalog/modules/shellcheck/update', 's1')
    await mountIn(ModuleUpdatesPage)
    await settle()
    fakeClock()
    await click(button('Tout mettre à jour (2)'))
    expect(bodyText()).toContain('gitleaks, ShellCheck')
    button('Tout mettre à jour (2)').dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await drive(4)
    expect(callsTo('POST', '/api/catalog/modules/gitleaks/update')).toHaveLength(1)
    expect(callsTo('POST', '/api/catalog/modules/shellcheck/update')).toHaveLength(0)
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Mise à jour de gitleaks en échec : les suivantes ne sont pas lancées.' }))
  })

  it('tout mettre à jour jusqu’au bout, vérification du catalogue et des bases', async () => {
    setUser('admin')
    const second = { ...gitleaks, id: 'shellcheck', name: 'ShellCheck' }
    route('GET', '/api/catalog/updates', () => view({ ready: ['gitleaks', 'shellcheck'], modules: [gitleaks, second] }))
    helperRoute('/api/catalog/modules/gitleaks/update', 'g1')
    helperRoute('/api/catalog/modules/shellcheck/update', 's1')
    helperRoute('/api/catalog/refresh', 'r1')
    helperRoute('/api/catalog/feeds/refresh', 'f1')
    await mountIn(ModuleUpdatesPage)
    await settle()
    fakeClock()
    await click(button('Tout mettre à jour (2)'))
    button('Tout mettre à jour (2)').dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await drive(6)
    expect(callsTo('POST', '/api/catalog/modules/gitleaks/update')).toHaveLength(1)
    expect(callsTo('POST', '/api/catalog/modules/shellcheck/update')).toHaveLength(1)
    await click(button('Vérifier maintenant'))
    await drive()
    expect(callsTo('POST', '/api/catalog/refresh')[0]!.body).toEqual({})
    await click(button('Mettre à jour les bases'))
    await drive()
    expect(callsTo('POST', '/api/catalog/feeds/refresh')[0]!.body).toEqual({ ids: ['trivy-db', 'osv-db'] })
  })

  it('erreur de chargement signalée', async () => {
    setUser('admin')
    route('GET', '/api/catalog/updates', () => {
      throw new Error('boom')
    })
    await mountIn(ModuleUpdatesPage)
    await settle()
    expect(toastAdd).toHaveBeenCalled()
  })

  it('lecteur : politique automatique, dernier passage, gel et couverture affichés', async () => {
    setUser('viewer')
    const policy = {
      auto: 'scanners', window: { days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'], start: '03:00', duration_minutes: 120 }, window_default: true, frozen: ['trivy'],
      last_run: {
        at: '2026-12-04T02:05:00Z', updated: [{ id: 'osv-scanner', version: '2.2.0', reason: null }],
        failed: [{ id: 'shellcheck', version: '0.11.0', reason: 'E_TESTBED' }],
        deferred: [{ id: 'sonarqube', version: '26.1.0', reason: 'manual' }, { id: 'trivy', version: '0.67.2', reason: 'frozen' }, { id: 'x', version: '1', reason: 'inconnue' }],
      },
    }
    route('GET', '/api/catalog/updates', () => view({ policy, modules: [{ ...gitleaks, auto: true }, { ...sonar, auto: false }, { ...trivy, frozen: true, auto: false }, { ...osv, frozen: true }] }))
    await mountIn(ModuleUpdatesPage)
    await settle()
    const txt = bodyText()
    expect(txt).toContain('Les scanners et les bases se mettent à jour d’eux-mêmes')
    expect(txt).toContain('Fenêtre : chaque jour, à partir de 03:00, pendant 2 h.')
    expect(txt).toContain('1 mis à jour, 1 en échec, 3 en attente')
    expect(txt).toContain('shellcheck 0.11.0 : échec (E_TESTBED)')
    expect(txt).toContain('SonarQube 26.1.0 : mise à jour à la main pour ce type de module')
    expect(txt).toContain('Trivy 0.67.2 : gelé à sa version')
    expect(txt).toContain('x 1 : inconnue')
    expect(txt).toContain('Automatique')
    expect(txt).toContain('À la main')
    expect(txt).toContain('Gelé')
    expect(buttons('Geler')).toHaveLength(0)
    expect(buttons('Enregistrer')).toHaveLength(0)
  })

  it('administrateur : gel, dégel, fenêtre personnalisée, services d’office après confirmation', async () => {
    setUser('admin')
    const policy = { auto: 'scanners', window: { days: ['sun'], start: '02:00', duration_minutes: 60 }, window_default: false, frozen: ['trivy'], last_run: null }
    route('GET', '/api/catalog/updates', () => view({ policy, modules: [{ ...gitleaks, auto: true, frozen: false }, { ...trivy, frozen: true, auto: false }, { ...osv, frozen: false, auto: true }] }))
    helperRoute('/api/catalog/updates/policy', 'p1')
    await mountIn(ModuleUpdatesPage)
    await settle()
    fakeClock()
    expect(bodyText()).toContain('Fenêtre : dim., à partir de 02:00, pendant 1 h.')
    await click(document.body.querySelector('[data-testid="freeze-gitleaks"]')!)
    await drive()
    expect(callsTo('POST', '/api/catalog/updates/policy')[0]!.body).toEqual({
      auto: 'scanners', window: { days: ['sun'], start: '02:00', duration_minutes: 60 }, frozen: ['gitleaks', 'trivy'],
    })
    await click(document.body.querySelector('[data-testid="freeze-trivy"]')!)
    await drive()
    expect(callsTo('POST', '/api/catalog/updates/policy')[1]!.body).toMatchObject({ frozen: [] })
    await click(document.body.querySelector('[data-testid="freeze-osv-scanner"]')!)
    await drive()
    expect(callsTo('POST', '/api/catalog/updates/policy')[2]!.body).toMatchObject({ frozen: ['osv-scanner', 'trivy'] })
    // Tous les modules, services compris : modale de confirmation avant l'envoi.
    const all = Array.from(document.body.querySelectorAll('[data-testid="auto-policy"] [role="radio"]'))[1] as HTMLElement
    await click(all)
    await click(document.body.querySelector('[data-testid="auto-save"]')!)
    expect(callsTo('POST', '/api/catalog/updates/policy')).toHaveLength(3)
    expect(bodyText()).toContain('Mettre à jour les services d’office')
    const confirm = buttons('Enregistrer').pop()!
    confirm.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await drive()
    expect(callsTo('POST', '/api/catalog/updates/policy')[3]!.body).toMatchObject({ auto: 'all', window: { days: ['sun'], start: '02:00', duration_minutes: 60 } })
  })

  it('administrateur : retour à la fenêtre par défaut et arrêt des mises à jour automatiques', async () => {
    setUser('admin')
    const policy = { auto: 'all', window: { days: ['sun'], start: '02:00', duration_minutes: 60 }, window_default: false, frozen: [], last_run: null }
    route('GET', '/api/catalog/updates', () => view({ policy, modules: [{ ...gitleaks, auto: true, frozen: false }] }))
    helperRoute('/api/catalog/updates/policy', 'p2')
    await mountIn(ModuleUpdatesPage)
    await settle()
    fakeClock()
    expect(bodyText()).toContain('services compris (sauvegarde et retour arrière automatiques)')
    const radios = Array.from(document.body.querySelectorAll('[data-testid="auto-policy"] [role="radio"]')) as HTMLElement[]
    await click(radios[2]!)
    await click(document.body.querySelector('[data-testid="auto-policy"] [role="switch"]')!)
    await click(document.body.querySelector('[data-testid="auto-save"]')!)
    await drive()
    expect(callsTo('POST', '/api/catalog/updates/policy')[0]!.body).toEqual({ auto: 'off', window: null, frozen: [] })
  })
})
