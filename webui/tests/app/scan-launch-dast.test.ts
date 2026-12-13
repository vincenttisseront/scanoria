// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.40 : section DAST de la modale de lancement. Profil sans DAST : rien ;
// profil avec DAST : modules et ce qui leur manque, cible par défaut, mode
// actif réservé à l'administrateur et confirmé avant le lancement, invites
// (connecteur IA, recette, application LLM), corps envoyé.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ScanLaunchModal from '~/components/ScanLaunchModal.vue'

const { navigate, toastAdd } = vi.hoisted(() => ({ navigate: vi.fn(), toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))
mockNuxtImport('navigateTo', () => navigate)

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  navigate.mockReset()
})
afterEach(() => {
  resetApi()
  clearBody()
})

const P = 'p1'
const T1 = '00000000-0000-4000-8000-0000000000a1'
const target = (over: Record<string, unknown> = {}) => ({
  id: T1, name: 'app', url: 'https://app.exemple.test/', kind: 'permanent', created_via: 'manual', mode: 'passive', llm_app: false,
  state: 'active', expires_at: null, active_confirmed: false, resolved: true, ...over,
})
const readiness = (over: Record<string, unknown> = {}) => ({
  covers_dast: true, ai_connector: false, project_no_send: false, default_target_id: T1, targets: [target()],
  modules: [
    { id: 'browser-agent', name: 'Agent navigateur Scanoria', ai: true, constraints: { llm_app: false, kinds: ['ephemeral'], created_via: ['recette'], modes: ['active'] } },
    { id: 'garak', name: 'garak', ai: true, constraints: { llm_app: true, kinds: ['permanent'], created_via: ['manual'], modes: ['passive', 'active'] } },
    { id: 'zap', name: 'OWASP ZAP', ai: false, constraints: null },
  ],
  ...over,
})
const props = { projectId: P, isArchive: false, defaultRef: 'main', branches: ['main'], profiles: ['rapide', 'release'], defaultProfile: 'release', open: true }
const dialog = () => document.body.querySelector('[role="dialog"]')!
const dialogs = () => [...document.body.querySelectorAll('[role="dialog"]')]
const status = (id: string) => dialog().querySelector(`[data-dast-module="${id}"]`)?.getAttribute('data-dast-status')

describe('lancement : section DAST', () => {
  it('opérateur : cible par défaut, statut de chaque module, invites, corps envoyé en passif', async () => {
    setUser('operator')
    route('GET', `/api/projects/${P}/dast-readiness`, () => readiness())
    route('POST', `/api/projects/${P}/scans`, () => ({ scan_id: 's1', number: 1, url: '/scans/s1', merged: false }))
    await mountIn(ScanLaunchModal, { props })
    await settle()
    expect(callsTo('GET', `/api/projects/${P}/dast-readiness`)[0]!.query).toEqual({ profile: 'release' })
    expect(dialog().textContent).toContain('Analyse dynamique (DAST)')
    expect(dialog().textContent).toContain('1 module(s) sur 3 prêt(s)')
    expect(status('zap')).toBe('ready')
    expect(status('garak')).toBe('needs-ai')
    expect(status('browser-agent')).toBe('needs-ai')
    expect(dialog().textContent).toContain('connecteur IA')
    // Aucun bouton d'administration pour un opérateur.
    expect(dialog().querySelector('[data-scan-dast-declare]')).toBeNull()
    expect(dialog().textContent).toContain('réservé aux administrateurs')
    await click(dialog().querySelector<HTMLButtonElement>('[data-scan-launch-submit]')!)
    await settle()
    expect(callsTo('POST', `/api/projects/${P}/scans`)[0]!.body).toEqual({ ref: 'main', profile: 'release', dast: { target_id: T1, mode: 'passive' } })
    expect(navigate).toHaveBeenCalledWith('/scans/s1')
  })

  it('administrateur : recette et application LLM demandées, mode actif confirmé avant le lancement', async () => {
    setUser('admin')
    route('GET', `/api/projects/${P}/dast-readiness`, () => readiness({ ai_connector: true }))
    route('POST', `/api/dast/targets/${T1}/active`, () => ({ target: target({ mode: 'active' }), request_id: 'r1' }))
    route('POST', `/api/projects/${P}/scans`, () => ({ scan_id: 's2', number: 2, url: '/scans/s2', merged: false }))
    const w = await mountIn(ScanLaunchModal, { props })
    await settle()
    expect(status('browser-agent')).toBe('needs-recette')
    expect(dialog().querySelector(`a[href="/projects/${P}#project-deploy"]`)).not.toBeNull()
    expect(status('garak')).toBe('needs-llm-app')
    expect(dialog().textContent).toContain('Déclarer une cible « application LLM »')
    expect(dialog().querySelector('[data-scan-dast-declare]')).not.toBeNull()
    const vm = w.vm as unknown as { dast: { mode: string } }
    vm.dast = { ...vm.dast, mode: 'active' }
    await settle()
    expect(dialog().querySelector('[data-scan-dast-active-warning]')).not.toBeNull()
    // Cible permanente en mode actif : avertissement rouge (1.2.4).
    expect(dialog().querySelector('[data-scan-dast-permanent-warning]')?.textContent).toContain('Cible permanente')
    await click(dialog().querySelector<HTMLButtonElement>('[data-scan-launch-submit]')!)
    await settle()
    // Modale de confirmation : rien n'est envoyé avant l'accusé.
    expect(callsTo('POST', `/api/dast/targets/${T1}/active`)).toHaveLength(0)
    const confirm = dialogs().find(d => d.textContent?.includes('Confirmer le mode actif sur app'))!
    expect(confirm.textContent).toContain('https://app.exemple.test/')
    const go = [...confirm.querySelectorAll('button')].find(b => b.textContent?.trim() === 'Confirmer et lancer')!
    expect(go.disabled).toBe(true)
    await click(confirm.querySelector('[role="checkbox"]')!)
    await click(go)
    await settle()
    expect(callsTo('POST', `/api/dast/targets/${T1}/active`)[0]!.body).toEqual({ confirm: true, url: 'https://app.exemple.test/' })
    expect(callsTo('POST', `/api/projects/${P}/scans`)[0]!.body).toEqual({ ref: 'main', profile: 'release', dast: { target_id: T1, mode: 'active' } })
  })

  it('administrateur : cible éphémère sans recette, lien vers « Utiliser comme recette » (1.1.41)', async () => {
    setUser('admin')
    route('GET', `/api/projects/${P}/dast-readiness`, () => readiness({ ai_connector: true, targets: [target({ kind: 'ephemeral', expires_at: '2026-12-31T00:00:00Z' })] }))
    await mountIn(ScanLaunchModal, { props })
    await settle()
    expect(status('browser-agent')).toBe('needs-recette')
    expect(dialog().querySelector('a[href="/system/dast"]')).not.toBeNull()
    expect(dialog().querySelector('[data-scan-dast-permanent-warning]')).toBeNull()
    expect(dialog().textContent).toContain('Utiliser cette cible éphémère comme recette')
  })

  it('« Aucune cible » : aucun DAST demandé ; cible LLM d’un projet sans envoi à l’IA signalée', async () => {
    setUser('admin')
    route('GET', `/api/projects/${P}/dast-readiness`, () => readiness({ ai_connector: true, project_no_send: true, targets: [target({ llm_app: true })] }))
    route('POST', `/api/projects/${P}/scans`, () => ({ scan_id: 's4', number: 4, url: '/scans/s4', merged: false }))
    const w = await mountIn(ScanLaunchModal, { props })
    await settle()
    expect(status('zap')).toBe('project-no-send')
    const vm = w.vm as unknown as { dast: { targetId: string | null } }
    vm.dast = { ...vm.dast, targetId: null }
    await settle()
    expect(status('zap')).toBe('no-target')
    expect(status('browser-agent')).toBe('needs-recette')
    await click(dialog().querySelector<HTMLButtonElement>('[data-scan-launch-submit]')!)
    await settle()
    expect(callsTo('POST', `/api/projects/${P}/scans`)[0]!.body).toEqual({ ref: 'main', profile: 'release', dast: null })
  })

  it('profil sans DAST ou aucun module DAST : aucune section, corps inchangé', async () => {
    setUser('admin')
    route('GET', `/api/projects/${P}/dast-readiness`, () => readiness({ covers_dast: false }))
    route('POST', `/api/projects/${P}/scans`, () => ({ scan_id: 's3', number: 3, url: '/scans/s3', merged: false }))
    await mountIn(ScanLaunchModal, { props: { ...props, defaultProfile: 'rapide' } })
    await settle()
    expect(dialog().querySelector('[data-scan-dast]')).toBeNull()
    await click(dialog().querySelector<HTMLButtonElement>('[data-scan-launch-submit]')!)
    await settle()
    expect(callsTo('POST', `/api/projects/${P}/scans`)[0]!.body).toEqual({ ref: 'main', profile: 'rapide' })
  })
})
