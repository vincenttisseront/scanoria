// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0.8 : exécution des modules en direct (progression, états, durées,
// journal en flux) et trous de couverture détaillés dans le détail d'une analyse.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { bodyText, clearBody, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ScanPage from '~/pages/scans/[id].vue'
import { formatDuration, type ScanDetail } from '~/composables/useScans'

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

describe('exécution des modules en direct', () => {
  it('progression, états, durées, résultats et journal en flux', async () => {
    setUser('operator')
    const started = new Date(Date.now() - 65_000).toISOString()
    route('GET', `/api/scans/${ID}`, () => detail({
      live: {
        phase: 'modules',
        updated_at: new Date().toISOString(),
        modules: [
          { id: 'gitleaks', status: 'ok', started_at: started, finished_at: started, duration_ms: 4200, results: 3 },
          { id: 'opengrep', status: 'running', started_at: started },
          { id: 'osv-scanner', status: 'error', started_at: started, finished_at: started, duration_ms: 900, error: { code: 'E_TOOL_EXIT', class: 'tool' } },
        ],
      },
    }))
    route('GET', `/api/scans/${ID}/modules/opengrep/live-log`, () => 'analyse de 120 fichiers\n')
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    const summary = document.body.querySelector('[data-testid="live-summary"]')!.textContent!
    expect(summary).toContain('2 / 3 module(s) terminé(s), 1 en cours')
    expect(summary).toContain('1 en échec')
    const git = document.body.querySelector('[data-testid="plan-module-gitleaks"]')!.textContent!
    expect(git).toContain('Réussi')
    expect(git).toContain('4.2 s')
    expect(git).toContain('3 résultat(s)')
    const og = document.body.querySelector('[data-testid="plan-module-opengrep"]')!.textContent!
    expect(og).toContain('En cours')
    expect(og).toMatch(/depuis 1 min 0[5-9] s/)
    expect(document.body.querySelector('[data-testid="plan-module-osv-scanner"]')!.textContent).toContain('E_TOOL_EXIT')
    ;(document.body.querySelector('[data-testid="toggle-log-opengrep"]') as HTMLButtonElement).click()
    await settle()
    const log = document.body.querySelector('[data-testid="module-log-opengrep"]')!.textContent!
    expect(log).toContain('analyse de 120 fichiers')
    expect(log).toContain('Fin du journal en direct')
  })

  it('récupération de la source, puis attente du runner', async () => {
    setUser('viewer')
    route('GET', `/api/scans/${ID}`, () => detail({ live: { phase: 'source', updated_at: null, modules: [] } }))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    expect(bodyText()).toContain('Récupération du dépôt et préparation des modules')
    expect(document.body.querySelector('[data-testid="toggle-log-opengrep"]')).toBeNull()
  })

  it('sans relevé du runner : démarrage annoncé', async () => {
    setUser('viewer')
    route('GET', `/api/scans/${ID}`, () => detail({ status: 'dispatched', live: null }))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    expect(bodyText()).toContain('Analyse transmise au runner')
  })

  it('analyse terminée : états de la base, journal complet', async () => {
    setUser('operator')
    route('GET', `/api/scans/${ID}`, () => detail({
      status: 'done', verdict: 'passed', finished_at: '2026-12-02T14:05:00Z',
      modules: [row('gitleaks', { status: 'ok', duration_ms: 125_000, results_count: 0, has_log: true }), row('opengrep', { status: 'ok' }), row('osv-scanner', { status: 'ok' })],
    }))
    route('GET', `/api/scans/${ID}/modules/gitleaks/log`, () => 'fin de gitleaks\n')
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    expect(document.body.querySelector('[data-testid="live-summary"]')).toBeNull()
    expect(document.body.querySelector('[data-testid="plan-module-gitleaks"]')!.textContent).toContain('2 min 05 s')
    ;(document.body.querySelector('[data-testid="toggle-log-gitleaks"]') as HTMLButtonElement).click()
    await settle()
    expect(document.body.querySelector('[data-testid="module-log-gitleaks"]')!.textContent).toContain('fin de gitleaks')
  })
})

describe('trous de couverture détaillés', () => {
  it('langage, verrouillage, fichiers ignorés, sorties et catégories avec modules à installer', async () => {
    setUser('viewer')
    route('GET', `/api/scans/${ID}`, () => detail({
      status: 'done', verdict: 'passed',
      coverage: {
        gaps: [
          { kind: 'language-without-module', language: 'python', files: 42, modules: ['opengrep', 'sonar-scanner', 'bandit'] },
          { kind: 'language-without-module', language: 'go', modules: [] },
          { kind: 'lockfile-missing', manifest: 'api/requirements.in', manager: 'pip' },
          { kind: 'lockfile-missing', manifest: 'tools/package.json', manager: null },
          { kind: 'skipped-files', count: 3, reasons: { size: 2, symlink: 1 }, sample: ['big.bin', 'l'] },
          { kind: 'skipped-files', count: 1, reasons: {}, sample: [] },
          { kind: 'output-truncated', module: 'trivy' },
          { kind: 'output-error', module: 'semgrep', code: 'invalid-json' },
          { kind: 'profile-category', category: 'licenses', module: null, reason: 'no-module' },
          { kind: 'profile-category', category: 'iac', module: null, reason: 'no-module' },
          // 1.1.29 : dépendances transitives non résolues en ligne.
          { kind: 'transitive-unresolved', module: 'osv-scanner', reason: 'offline' },
          { kind: 'transitive-unresolved', module: 'osv-b', reason: 'failed' },
          // 1.6.1 : suivi des données entre fichiers.
          { kind: 'interfile-partial', module: 'opengrep', reason: 'partial', rules: ['scanoria-js-taint-path'] },
          { kind: 'interfile-partial', module: 'og-b', reason: 'failed', rules: [] },
          { kind: 'witness-missed', module: 'opengrep', language: 'java', path: 'lib', cwes: ['CWE-89'], count: 1, total: 6 },
        ],
      },
      gap_hints: { licenses: ['dependency-track', 'syft'], iac: [] },
    }))
    await mountIn(ScanPage, { route: `/scans/${ID}` })
    await settle()
    const text = bodyText()
    expect(text).toContain('Langage python (42 fichier(s)) : aucun module d’analyse de code installé n’a abouti. Modules qui le couvriraient : opengrep, sonar-scanner, bandit.')
    expect(text).toContain('Langage go : aucun module')
    expect(text).toContain('Fichier de verrouillage absent pour api/requirements.in (pip)')
    expect(text).toContain('Fichier de verrouillage absent pour tools/package.json :')
    expect(text).toContain('3 fichier(s) non analysé(s) (trop gros : 2, lien symbolique : 1), par exemple : big.bin, l.')
    expect(text).toContain('1 fichier(s) non analysé(s) (—).')
    expect(text).toContain('Sortie du module trivy tronquée')
    expect(text).toContain('Sortie du module semgrep illisible (invalid-json)')
    expect(text).toContain('un module qui produit un SBOM (Syft) suffit. À installer depuis le Catalogue : dependency-track, syft.')
    expect(text).toContain('Module osv-scanner : service de résolution des dépendances injoignable, seules les dépendances déclarées ont été vérifiées')
    expect(text).toContain('Module osv-b : résolution des dépendances transitives en échec')
    expect(text).toContain('Module opengrep : 1 défaut(s) témoin(s) sur 6 non retrouvé(s) en java dans le dossier lib (CWE-89).')
    expect(text).toContain('Module opengrep : suivi des données entre fichiers arrêté au délai pour scanoria-js-taint-path.')
    expect(text).toContain('Module og-b : suivi des données entre fichiers en échec')
    expect(text).not.toContain('Langage sans module')
  })
})

describe('durées lisibles', () => {
  it('ms, secondes, minutes, valeurs absentes', () => {
    expect(formatDuration(850)).toBe('850 ms')
    expect(formatDuration(12_400)).toBe('12.4 s')
    expect(formatDuration(185_000)).toBe('3 min 05 s')
    expect(formatDuration(null)).toBe('—')
    expect(formatDuration(undefined)).toBe('—')
    expect(formatDuration(-1)).toBe('—')
  })
})
