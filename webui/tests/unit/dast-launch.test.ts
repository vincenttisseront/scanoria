// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.40 : ce qui manque à un module DAST au lancement d'une analyse, mêmes
// règles que le runner (aidast.refusal), et contraintes lues dans le manifeste
// (bloc absent ou mal formé = le plus strict).

import { describe, expect, it } from 'vitest'
import { dastModuleStatus, type DastLaunchModule, type DastLaunchTarget } from '../../shared/dast'
import { moduleConstraints } from '../../server/dast/readiness'

const target = (over: Partial<DastLaunchTarget> = {}): DastLaunchTarget => ({
  id: 't', name: 'recette', url: 'https://app.exemple.test/', kind: 'permanent', created_via: 'manual', mode: 'passive', llm_app: false,
  state: 'active', expires_at: null, active_confirmed: false, resolved: true, ...over,
})
const zap: DastLaunchModule = { id: 'zap', name: 'ZAP', ai: false, constraints: null }
const browser: DastLaunchModule = { id: 'browser-agent', name: 'Agent', ai: true, constraints: { llm_app: false, kinds: ['ephemeral'], created_via: ['recette'], modes: ['active'] } }
const garak: DastLaunchModule = { id: 'garak', name: 'garak', ai: true, constraints: { llm_app: true, kinds: ['permanent', 'ephemeral'], created_via: ['manual', 'surface', 'recette'], modes: ['passive', 'active'] } }

describe('statut d’un module DAST au lancement', () => {
  it('module sans IA : une cible résolue suffit', () => {
    expect(dastModuleStatus(zap, null, 'passive', false)).toBe('no-target')
    expect(dastModuleStatus(zap, target({ resolved: false }), 'passive', false)).toBe('target-unresolved')
    expect(dastModuleStatus(zap, target(), 'active', false)).toBe('ready')
  })

  it('module IA : connecteur, application LLM, recette, mode', () => {
    expect(dastModuleStatus(garak, target(), 'passive', false)).toBe('needs-ai')
    expect(dastModuleStatus(garak, target(), 'passive', true)).toBe('needs-llm-app')
    expect(dastModuleStatus(garak, target({ llm_app: true }), 'passive', true)).toBe('ready')
    expect(dastModuleStatus(browser, null, 'passive', true)).toBe('needs-recette')
    expect(dastModuleStatus(browser, target(), 'active', true)).toBe('needs-recette')
    const recette = target({ kind: 'ephemeral', created_via: 'recette' })
    expect(dastModuleStatus(browser, recette, 'passive', true)).toBe('needs-active')
    expect(dastModuleStatus(browser, recette, 'active', true)).toBe('ready')
    const passiveOnly: DastLaunchModule = { ...garak, constraints: { ...garak.constraints!, llm_app: false, modes: ['passive'] } }
    expect(dastModuleStatus(passiveOnly, target(), 'active', true)).toBe('needs-passive')
    const ephemeralOnly: DastLaunchModule = { ...garak, constraints: { ...garak.constraints!, llm_app: false, kinds: ['ephemeral'] } }
    expect(dastModuleStatus(ephemeralOnly, target(), 'passive', true)).toBe('needs-kind')
    const surfaceOnly: DastLaunchModule = { ...garak, constraints: { ...garak.constraints!, llm_app: false, created_via: ['surface'] } }
    expect(dastModuleStatus(surfaceOnly, target(), 'passive', true)).toBe('needs-kind')
    expect(dastModuleStatus(surfaceOnly, null, 'passive', true)).toBe('no-target')
    expect(dastModuleStatus(zap, target({ llm_app: true }), 'passive', false, true)).toBe('project-no-send')
    expect(dastModuleStatus(zap, target(), 'passive', false, true)).toBe('ready')
  })

  it('contraintes du manifeste : seulement pour un module relié au relais, échec fermé', () => {
    expect(moduleConstraints('target', { llm_app: false, kinds: [], created_via: [], modes: [] })).toBeNull()
    expect(moduleConstraints(undefined, undefined)).toBeNull()
    expect(moduleConstraints('browser+ai-relay', { llm_app: false, kinds: ['ephemeral', 'ephemeral'], created_via: ['recette'], modes: ['active'] }))
      .toEqual({ llm_app: false, kinds: ['ephemeral'], created_via: ['recette'], modes: ['active'] })
    const strict = { llm_app: true, kinds: [], created_via: [], modes: [] }
    expect(moduleConstraints('target+ai-relay', undefined)).toEqual(strict)
    expect(moduleConstraints('target+ai-relay', { llm_app: false, kinds: ['autre'], created_via: [], modes: [] })).toEqual(strict)
    expect(moduleConstraints('target+ai-relay', { llm_app: false, kinds: [], created_via: [], modes: [], extra: 1 })).toEqual(strict)
  })
})
