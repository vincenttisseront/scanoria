// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.8 : fenêtre « Activité en direct » du détail d'une analyse (étapes du
// runner et de la console, commandes, sorties, raisons en clair, « en attente
// de : … »), et plus aucun module « Réussi » avant d'avoir tourné.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, callsTo, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ScanPage from '~/pages/scans/[id].vue'
import type { ScanDetail } from '~/composables/useScans'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
})
afterEach(() => {
  resetApi()
  clearBody()
})

const ID = '5d2c1b0a-9e8f-4a7b-8c6d-1e2f3a4b5c6d'
const DIGEST = `sha256:${'a'.repeat(64)}`
const mod = (id: string, categories: string[]) => ({
  id, version: '1.0.0', image_digest: DIGEST, categories, options: {}, feeds: [], timeout_s: 600, history: 'shallow' as const, reason: 'category' as const,
})
const row = (id: string, over: Record<string, unknown> = {}) => ({
  module_id: id, module_version: '1.0.0', image_digest: DIGEST, feeds: [], status: 'pending', error_class: null, attempts: 0,
  results_count: null, duration_ms: null, has_log: false, started_at: null, finished_at: null, ...over,
})

function detail(over: Partial<ScanDetail>): ScanDetail {
  return {
    id: ID, project_id: 'p1', project_name: 'Boutique', project_slug: 'boutique', number: 9, trigger: 'manual',
    priority: 40, effective_priority: 40, ref: 'main', commit_sha: 'c'.repeat(40), profile: 'complet', status: 'running', verdict: null,
    attempt: 1, error: null, replay_of: null, queued_at: '2026-12-02T14:00:00Z', started_at: '2026-12-02T14:00:01Z', finished_at: null,
    gate: 'defaut',
    plan: {
      source: { kind: 'git', ref: 'main', commit: 'c'.repeat(40), history: 'full' },
      profile: { slug: 'complet', categories: ['secrets', 'sast', 'sca', 'licenses'] },
      gate: { slug: 'defaut' },
      modules: [mod('gitleaks', ['secrets']), mod('opengrep', ['sast']), mod('osv-scanner', ['sca'])],
      gaps: [],
      timeout_s: 1800,
      created_at: '2026-12-02T14:00:01Z',
    },
    coverage: { gaps: [] },
    verdict_details: null, requested_by_username: 'admin', by_api_token: false, queue_position: null,
    modules: [row('gitleaks'), row('opengrep'), row('osv-scanner')],
    ...over,
  } as ScanDetail
}

const ev = (seq: number, sec: number, o: Record<string, unknown>) => ({ seq, ts: new Date(Date.now() - (60 - sec) * 1000).toISOString(), lvl: 'info', attempt: 1, ...o })

describe('activité en direct', () => {
  it('étapes, commande, sorties, raison en clair et attente expliquée', async () => {
    setUser('operator')
    const started = new Date(Date.now() - 50_000).toISOString()
    route('GET', `/api/scans/${ID}`, () => detail({
      live: {
        phase: 'modules',
        updated_at: new Date().toISOString(),
        modules: [
          // Relevé d'un runner antérieur : module prévu à l'état « ok » sans fin connue.
          { id: 'gitleaks', status: 'ok', started_at: null },
          { id: 'opengrep', status: 'running', started_at: started },
          { id: 'osv-scanner', status: 'skipped', started_at: started, finished_at: started, duration_ms: 70, error: { code: 'E_RELAY_UNAVAILABLE', class: 'input' } },
        ],
      },
    }))
    route('GET', `/api/scans/${ID}/activity`, () => ({
      attempts: [1],
      attempt: 1,
      next: 999,
      eof: true,
      live: true,
      events: [
        ev(1, 1, { ev: 'job.start', data: { planned: 3, runnable: 3, source: 'git' } }),
        ev(2, 2, { ev: 'source.start', data: { kind: 'git', ref: 'main', history: 'full' } }),
        ev(3, 8, { ev: 'source.done', data: { commit: 'c'.repeat(40), files: 120, bytes: 2048, skipped: 0, mirror: 'fetched', duration_ms: 6000 } }),
        ev(4, 9, { ev: 'module.run', mod: 'opengrep', data: { command: 'opengrep scan --sarif /src', image: 'opengrep@sha256:abc', input: 'src', network: 'none', memory_mb: 1024, cpus: 1, timeout_s: 900 } }),
        ev(5, 10, { lvl: 'debug', ev: 'out', mod: 'opengrep', text: 'Scanning 120 files' }),
        ev(6, 10, { lvl: 'warn', ev: 'module.end', mod: 'osv-scanner', data: { status: 'skipped', duration_ms: 70, code: 'E_RELAY_UNAVAILABLE', message: 'the AI relay is not running' } }),
      ],
    }))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    const box = document.body.querySelector('[data-testid="activity-box"]')!.textContent!
    expect(box).toContain('Tâche prise par le runner')
    expect(box).toContain('$ opengrep scan --sarif /src')
    expect(box).toContain('Scanning 120 files')
    expect(box).toContain('Analyse mise en file d’attente')
    const waiting = document.body.querySelector('[data-testid="activity-waiting"]')!.textContent!
    expect(waiting).toContain('En attente de :')
    expect(waiting).toContain('opengrep')
    expect(waiting).toContain('dernière sortie il y a')
    // Plus de « Réussi » pour un module qui n'a pas tourné.
    expect(document.body.querySelector('[data-testid="plan-module-gitleaks"]')!.textContent).toContain('En attente')
    expect(document.body.querySelector('[data-testid="plan-module-gitleaks"]')!.textContent).not.toContain('Réussi')
    // Raison en clair d'un module ignoré.
    const reason = document.body.querySelector('[data-testid="module-reason-osv-scanner"]')!.textContent!
    expect(reason).toContain('Le relais IA est indisponible')
    expect(reason).toContain('the AI relay is not running')
    // Recherche dans le journal.
    const input = document.body.querySelector('input[data-testid="activity-search"], [data-testid="activity-search"] input') as HTMLInputElement
    input.value = 'Scanning'
    input.dispatchEvent(new Event('input'))
    await settle()
    const filtered = document.body.querySelector('[data-testid="activity-box"]')!.textContent!
    expect(filtered).toContain('Scanning 120 files')
    expect(filtered).not.toContain('Tâche prise par le runner')
    // Pause : instantané figé, puis reprise.
    const pause = document.body.querySelector('[data-testid="activity-pause"]') as HTMLButtonElement
    pause.click()
    await settle()
    expect(pause.textContent).toContain('Reprendre')
    pause.click()
    await settle()
    expect(pause.textContent).toContain('Pause')
  })

  it('analyse en file : la place attendue est annoncée', async () => {
    setUser('viewer')
    route('GET', `/api/scans/${ID}`, () => detail({ status: 'queued', started_at: null, queue_position: 2, live: null }))
    route('GET', `/api/scans/${ID}/activity`, () => ({ attempts: [], attempt: null, events: [], next: 0, eof: true, live: false }))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    expect(document.body.querySelector('[data-testid="activity-waiting"]')!.textContent).toContain('une place libre du runner (position 2 dans la file)')
    expect(callsTo('GET', `/api/scans/${ID}/activity`).length).toBeGreaterThan(0)
  })

  it('analyse terminée sans journal (antérieure à la 1.1.8) : dit clairement', async () => {
    setUser('viewer')
    route('GET', `/api/scans/${ID}`, () => detail({ status: 'done', verdict: 'passed', finished_at: '2026-12-02T14:05:00Z', live: null }))
    route('GET', `/api/scans/${ID}/activity`, () => ({ attempts: [], attempt: null, events: [], next: 0, eof: true, live: false }))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    expect(document.body.querySelector('[data-testid="activity-waiting"]')).toBeNull()
    expect(document.body.querySelector('[data-testid="activity-empty"]')!.textContent).toContain('antérieure à la version 1.1.8')
    expect(bodyText()).toContain('Analyse terminée : Terminée')
  })

  it('reprise à la tentative suivante, pause, copie et téléchargement', async () => {
    setUser('operator')
    route('GET', `/api/scans/${ID}`, () => detail({ status: 'done', verdict: 'passed', attempt: 2, finished_at: new Date().toISOString(), live: null }))
    route('GET', `/api/scans/${ID}/activity`, (event) => {
      const q = new URL(event.node.req.url ?? '', 'http://x').searchParams
      if (q.get('attempt') === '2') {
        return { attempts: [1, 2], attempt: 2, next: 50, eof: true, live: false,
          events: [ev(1, 30, { attempt: 2, ev: 'job.start', data: { planned: 3, runnable: 3, source: 'git' } })] }
      }
      if (q.get('offset') === '0') {
        return { attempts: [1, 2], attempt: 1, next: 40, eof: false, live: false,
          events: [ev(1, 1, { ev: 'job.start', data: { planned: 3, runnable: 3, source: 'git' } })] }
      }
      return { attempts: [1, 2], attempt: 1, next: 80, eof: true, live: false,
        events: [ev(2, 5, { lvl: 'error', ev: 'module.end', mod: 'opengrep', data: { status: 'error', code: 'E_TIMEOUT', duration_ms: 900_000 } })] }
    })
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    const queries = callsTo('GET', `/api/scans/${ID}/activity`).map(c => `${c.query.attempt ?? ''}:${c.query.offset}`)
    expect(queries).toEqual([':0', '1:40', '2:0'])
    expect(document.body.querySelector('[data-testid="activity-box"]')!.textContent).toContain('opengrep')

    // Copie : presse-papiers en texte brut, puis échec signalé.
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    ;(document.body.querySelector('[data-testid="activity-copy"]') as HTMLButtonElement).click()
    await settle()
    expect(writeText).toHaveBeenCalledOnce()
    expect(writeText.mock.calls[0]![0]).toContain('opengrep')
    writeText.mockRejectedValueOnce(new Error('refusé'))
    ;(document.body.querySelector('[data-testid="activity-copy"]') as HTMLButtonElement).click()
    await settle()
    expect(writeText).toHaveBeenCalledTimes(2)

    // Téléchargement : fichier texte nommé d'après l'analyse.
    const created = vi.fn(() => 'blob:x')
    const revoke = vi.fn()
    Object.assign(URL, { createObjectURL: created, revokeObjectURL: revoke })
    const clicks: string[] = []
    const orig = HTMLAnchorElement.prototype.click
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) {
      clicks.push(this.download)
    }
    try {
      ;(document.body.querySelector('[data-testid="activity-download"]') as HTMLButtonElement).click()
      await settle()
    }
    finally {
      HTMLAnchorElement.prototype.click = orig
    }
    expect(created).toHaveBeenCalledOnce()
    expect(clicks).toEqual(['scanoria-analyse-9-activite.log'])
  })

  it('erreur de lecture du journal : message affiché', async () => {
    setUser('viewer')
    route('GET', `/api/scans/${ID}`, () => detail({ status: 'done', verdict: 'passed', finished_at: '2026-12-02T14:05:00Z', live: null }))
    route('GET', `/api/scans/${ID}/activity`, () => apiFail(500, 'E_INTERNAL'))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    const log = document.body.querySelector('[data-testid="activity-log"]')!
    expect(log.querySelector('[data-testid="error-alert"]')).not.toBeNull()
  })
})
