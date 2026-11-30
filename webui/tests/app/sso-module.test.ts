// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Connexion unique d'un module (1.0, chantier B) dans le détail du catalogue :
// état, proposition automatique et « plus tard », activation confirmée par une
// modale de la console avec indicateur d'attente, client public exigé, retour au
// compte local signalé, module sans OIDC, lecteur sans bouton ; français et anglais.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ModuleSso from '~/components/ModuleSso.vue'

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

const URL = '/api/catalog/modules/dependency-track/sso'
const PROPS = { moduleId: 'dependency-track', name: 'OWASP Dependency-Track', isAdmin: true }
const BASE = {
  module_id: 'dependency-track', supported: true, unsupported_reason: null, ready: true, state: 'disabled', reverted: false,
  reason: null, error: null, provider: { id: 'p1', name: 'entreprise', public: true }, wanted: false, client_id: null,
  effective_client_id: 'scanoria-console', proposed: true, redirect_uri: 'https://dtrack.analyse.exemple.test/static/oidc-callback.html',
  issuer: 'https://idp.exemple.test/realms/scanoria', applied_at: null, pending_request: null, local_admin_kept: true,
}

describe('connexion unique d’un module', () => {
  it('proposition automatique : adresse de rappel, secours rappelé, « plus tard »', async () => {
    setUser('admin')
    let view: Record<string, unknown> = { ...BASE }
    route('GET', URL, () => view)
    route('POST', URL, () => {
      view = { ...BASE, proposed: false }
      return { request_id: null, status: 'saved' }
    })
    const w = await mountIn(ModuleSso, { props: PROPS })
    await settle()
    expect(w.text()).toContain('Connexion unique')
    expect(w.text()).toContain('Désactivée')
    expect(w.find('[data-testid="module-sso-proposal"]').exists()).toBe(true)
    expect(w.find('[data-testid="module-sso-redirect"]').text()).toBe(BASE.redirect_uri)
    expect(w.text()).toContain('Le compte administrateur local du module reste valable')
    await click(button('Plus tard'))
    await settle()
    expect(callsTo('POST', URL)[0]!.body).toEqual({ enabled: false, declined: true })
    expect(w.find('[data-testid="module-sso-proposal"]').exists()).toBe(false)
  })

  it('activation confirmée par une modale, puis suivie jusqu’au résultat', async () => {
    setUser('admin')
    route('GET', URL, () => ({ ...BASE, proposed: false }))
    route('POST', URL, () => ({ request_id: 'r1' }))
    route('GET', '/api/requests/r1', () => ({ id: 'r1', type: 'configure-service-sso', status: 'ok', code: 'OK', step: null, message: null, output: null }))
    const w = await mountIn(ModuleSso, { props: PROPS })
    await settle()
    await click(w.find('[data-testid="module-sso-enable"]').element as HTMLElement)
    expect(bodyText()).toContain('Activer la connexion unique de OWASP Dependency-Track ?')
    expect(bodyText()).toContain('administrateurs → Administrators')
    expect(callsTo('POST', URL)).toHaveLength(0)
    vi.useFakeTimers({ toFake: ['setTimeout', 'setInterval', 'clearTimeout', 'clearInterval'] })
    const buttons = [...document.body.querySelectorAll('button')].filter(b => b.textContent?.trim() === 'Activer')
    buttons.pop()!.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    for (let i = 0; i < 3; i++) await vi.advanceTimersByTimeAsync(2100)
    await settle()
    expect(callsTo('POST', URL)[0]!.body).toEqual({ enabled: true, client_id: null })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Connexion unique appliquée.' }))
  })

  it('client confidentiel : activation impossible sans identifiant client public', async () => {
    setUser('admin')
    route('GET', URL, () => ({ ...BASE, proposed: false, provider: { id: 'p1', name: 'entreprise', public: false }, effective_client_id: null }))
    const w = await mountIn(ModuleSso, { props: PROPS })
    await settle()
    const enable = w.find('[data-testid="module-sso-enable"]')
    expect(enable.attributes('disabled')).toBeDefined()
    await w.find('input').setValue('scanoria-dtrack')
    expect(w.find('[data-testid="module-sso-enable"]').attributes('disabled')).toBeUndefined()
  })

  it('active : texte de rôles, bouton de désactivation ; erreur affichée', async () => {
    setUser('admin')
    route('GET', URL, () => ({ ...BASE, state: 'active', wanted: true, proposed: false, error: { code: 'E_SSO_ROLLED_BACK', message: 'x' } }))
    const w = await mountIn(ModuleSso, { props: PROPS })
    await settle()
    expect(w.find('[data-testid="module-sso-state"]').text()).toBe('Active')
    expect(w.text()).toContain('par le fournisseur « entreprise »')
    expect(w.text()).toContain('configuration précédente remise')
    expect(w.find('[data-testid="module-sso-disable"]').exists()).toBe(true)
    expect(w.find('[data-testid="module-sso-enable"]').exists()).toBe(false)
  })

  it('retour au compte local signalé, jamais en silence', async () => {
    setUser('admin')
    route('GET', URL, () => ({ ...BASE, provider: null, proposed: false, reverted: true, reason: 'provider-removed', wanted: true }))
    const w = await mountIn(ModuleSso, { props: PROPS })
    await settle()
    expect(w.find('[data-testid="module-sso-reverted"]').text()).toContain('le module est revenu aux comptes locaux')
    expect(w.text()).toContain('Aucun fournisseur OIDC actif')
  })

  it('module sans OIDC : explication, aucun bouton', async () => {
    setUser('admin')
    route('GET', '/api/catalog/modules/sonarqube/sso', () => ({ ...BASE, module_id: 'sonarqube', supported: false, unsupported_reason: 'community-no-oidc', state: 'unsupported', proposed: false }))
    const w = await mountIn(ModuleSso, { props: { ...PROPS, moduleId: 'sonarqube', name: 'SonarQube' } })
    await settle()
    expect(w.find('[data-testid="module-sso-unsupported"]').text()).toContain('SonarQube Community Build n’a ni OIDC')
    expect(w.find('[data-testid="module-sso-enable"]').exists()).toBe(false)
  })

  it('lecteur : état seul, ni proposition ni bouton', async () => {
    setUser('viewer')
    route('GET', URL, () => ({ ...BASE, issuer: null, redirect_uri: null, client_id: null, effective_client_id: null }))
    const w = await mountIn(ModuleSso, { props: { ...PROPS, isAdmin: false } })
    await settle()
    expect(w.find('[data-testid="module-sso-proposal"]').exists()).toBe(false)
    expect(w.find('[data-testid="module-sso-enable"]').exists()).toBe(false)
    expect(w.find('[data-testid="module-sso-redirect"]').exists()).toBe(false)
  })

  it('anglais', async () => {
    await setLocale('en')
    setUser('admin')
    route('GET', URL, () => ({ ...BASE }))
    const w = await mountIn(ModuleSso, { props: PROPS })
    await settle()
    expect(w.text()).toContain('Single sign-on')
    expect(w.text()).toContain('Later')
    expect(w.text()).toContain('Redirect URI to declare at the provider')
  })
})
