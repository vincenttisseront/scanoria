// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Bannière de la file IA (page Santé des analyses) : file vide, file chargée
// avec la tâche en cours, l'ordre, les classes et la durée estimée,
// serveur injoignable, rien sans connecteur ni pour un lecteur, anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import HealthPage from '~/pages/scans/health.vue'

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const health = () => ({ windows: { 7: [], 30: [] }, recent_failures: [], generated_at: '2026-12-02T09:00:00Z' })
const now = () => new Date().toISOString()

function busyQueue(patch: Record<string, unknown> = {}) {
  return {
    enabled: true, circuit: 'closed', queued: 4,
    by_class: [{ class: 'interactive', n: 1 }, { class: 'precompute', n: 1 }, { class: 'nightly-testbed', n: 2 }],
    running: { kind: 'testbed', subject: 'explain-finding', class: 'nightly-testbed', since: now(), estimate_s: 600, elapsed_s: 125 },
    next: [
      { kind: 'diagnose-appliance', subject: null, class: 'interactive', since: now(), estimate_s: 40 },
      { kind: 'summarize-scan', subject: null, class: 'precompute', since: now(), estimate_s: 90 },
      { kind: 'testbed', subject: 'triage-finding', class: 'nightly-testbed', since: now(), estimate_s: 700 },
      { kind: 'testbed', subject: 'release-notes', class: 'nightly-testbed', since: now(), estimate_s: 60 },
    ],
    estimate_s: 1365, estimate_partial: true, expired_24h: 3, ...patch,
  }
}

describe('bannière de la file IA', () => {
  it('file chargée : tâche en cours, prochaines tâches dans l’ordre, durée estimée, tâches expirées', async () => {
    setUser('operator')
    route('GET', '/api/health/scans', () => health())
    route('GET', '/api/ai/queue', () => busyQueue())
    await mountIn(HealthPage, { route: '/scans/health' })
    await settle()
    const text = bodyText()
    expect(text).toContain('File IA : 4 tâches en attente')
    expect(text).toContain('En cours : Banc d’essai : Explication d’un résultat (banc d’essai nocturne)')
    expect(text).toContain('demande d’une personne : 1')
    expect(text).toContain('Résumé d’analyse · précalcul')
    expect(text).toContain('File vide dans environ')
    expect(text).toContain('Estimation approximative')
    expect(text).toContain('Ordre de passage')
    expect(text).toContain('3 tâches périmées retirées')
    expect(document.body.querySelectorAll('[data-testid="ai-queue-next"] li')).toHaveLength(4)
    expect(text).not.toContain('Ollama injoignable')
  })

  it('serveur injoignable : avertissement', async () => {
    setUser('operator')
    route('GET', '/api/health/scans', () => health())
    route('GET', '/api/ai/queue', () => busyQueue({ circuit: 'open', estimate_partial: false, expired_24h: 0 }))
    await mountIn(HealthPage, { route: '/scans/health' })
    await settle()
    const text = bodyText()
    expect(text).toContain('Serveur Ollama injoignable')
    expect(text).not.toContain('Estimation approximative')
    expect(text).not.toContain('périmée')
  })

  it('file vide ; aucune bannière sans connecteur ni pour un lecteur', async () => {
    setUser('operator')
    route('GET', '/api/health/scans', () => health())
    route('GET', '/api/ai/queue', () => ({ enabled: true, circuit: 'closed', queued: 0, by_class: [], running: null, next: [], estimate_s: null, estimate_partial: false, expired_24h: 0 }))
    await mountIn(HealthPage, { route: '/scans/health' })
    await settle()
    expect(bodyText()).toContain('File IA vide')
    resetApi()
    clearBody()

    route('GET', '/api/health/scans', () => health())
    route('GET', '/api/ai/queue', () => ({ enabled: false, circuit: 'closed', queued: 0, by_class: [], running: null, next: [], estimate_s: null, estimate_partial: false, expired_24h: 0 }))
    await mountIn(HealthPage, { route: '/scans/health' })
    await settle()
    expect(document.body.querySelector('[data-testid="ai-queue-banner"]')).toBeNull()
    resetApi()
    clearBody()

    setUser('viewer')
    let asked = 0
    route('GET', '/api/health/scans', () => health())
    route('GET', '/api/ai/queue', () => {
      asked++
      return busyQueue()
    })
    await mountIn(HealthPage, { route: '/scans/health' })
    await settle()
    expect(document.body.querySelector('[data-testid="ai-queue-banner"]')).toBeNull()
    expect(asked).toBe(0)
  })

  it('en anglais', async () => {
    await setLocale('en')
    setUser('operator')
    route('GET', '/api/health/scans', () => health())
    route('GET', '/api/ai/queue', () => busyQueue())
    await mountIn(HealthPage, { route: '/scans/health' })
    await settle()
    const text = bodyText()
    expect(text).toContain('AI queue: 4 tasks waiting')
    expect(text).toContain('Next tasks, in order')
  })
})
