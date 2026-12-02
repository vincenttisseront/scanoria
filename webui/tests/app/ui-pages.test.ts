// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Interface (1.1) : frise chronologique d'une analyse, résultats regroupés,
// tendance du tableau de bord, actions rapides des projets et assistant
// d'ajout en trois étapes (test de connexion, première analyse).

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import ScanPage from '~/pages/scans/[id].vue'
import FindingsPage from '~/pages/findings/index.vue'
import ProjectsPage from '~/pages/projects/index.vue'
import NewProjectPage from '~/pages/projects/new.vue'
import Trends from '~/components/dashboard/Trends.vue'
import type { ScanDetail } from '~/composables/useScans'

const { toastAdd, navigate } = vi.hoisted(() => ({ toastAdd: vi.fn(), navigate: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))
mockNuxtImport('navigateTo', () => navigate)

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  toastAdd.mockReset()
  navigate.mockReset()
})
afterEach(() => {
  resetApi()
  clearBody()
})

const SCAN = '5d2c1b0a-9e8f-4a7b-8c6d-1e2f3a4b5c6d'
const PROJECT = '11111111-1111-4111-8111-111111111111'

function input(el: Element, value: string) {
  (el as HTMLInputElement).value = value
  el.dispatchEvent(new Event('input', { bubbles: true }))
}

describe('frise chronologique d’une analyse', () => {
  it('une barre par module démarré, à sa place sur l’axe ; les autres sans barre', async () => {
    setUser('viewer')
    const mod = (id: string) => ({ id, version: '1', image_digest: null, categories: ['sca'], options: {}, feeds: [], timeout_s: 600, history: 'shallow', reason: 'category' })
    const row = (id: string, over: Record<string, unknown>) => ({ module_id: id, module_version: '1', image_digest: null, feeds: [], status: 'pending', error_class: null, attempts: 1, results_count: null, duration_ms: null, has_log: false, started_at: null, finished_at: null, ...over })
    route('GET', `/api/scans/${SCAN}`, () => ({
      id: SCAN, project_id: PROJECT, project_name: 'Boutique', project_slug: 'boutique', number: 4, trigger: 'manual', priority: 40, effective_priority: 40,
      ref: 'main', commit_sha: null, profile: 'complet', status: 'done', verdict: 'passed', attempt: 1, error: null, replay_of: null,
      queued_at: '2026-12-02T14:00:00Z', started_at: '2026-12-02T14:00:00Z', finished_at: '2026-12-02T14:01:40Z', gate: 'defaut',
      plan: { source: { kind: 'git' }, profile: { slug: 'complet', categories: ['sca'] }, gate: { slug: 'defaut' }, modules: [mod('gitleaks'), mod('trivy'), mod('checkov')], gaps: [], timeout_s: 1800, created_at: '2026-12-02T14:00:00Z' },
      coverage: { gaps: [] }, verdict_details: null, requested_by_username: 'admin', by_api_token: false, queue_position: null,
      modules: [
        row('gitleaks', { status: 'ok', started_at: '2026-12-02T14:00:00Z', duration_ms: 20_000 }),
        row('trivy', { status: 'error', started_at: '2026-12-02T14:00:50Z', duration_ms: 50_000 }),
        row('checkov', { status: 'not-applicable' }),
      ],
    } as unknown as ScanDetail))
    route('GET', `/api/scans/${SCAN}/sbom`, () => apiFail(404, 'E_NOT_FOUND'))
    await mountIn(ScanPage, { route: `/scans/${SCAN}` })
    await settle()
    const timeline = document.body.querySelector('[data-testid="scan-timeline"]')!
    expect(timeline.textContent).toContain('Durée totale : 1 min 40 s')
    const bar = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="timeline-${id}"] [role="img"]`)
    expect(bar('gitleaks')!.style.left).toBe('0%')
    expect(bar('gitleaks')!.style.width).toBe('20%')
    expect(bar('trivy')!.style.left).toBe('50%')
    expect(bar('trivy')!.getAttribute('aria-label')).toContain('trivy')
    expect(bar('checkov')).toBeNull()
  })
})

describe('résultats regroupés', () => {
  it('regroupement par fichier avec compteurs ; un clic filtre la liste', async () => {
    setUser('viewer')
    route('GET', '/api/findings', () => ({ items: [], total: 0 }))
    route('GET', '/api/findings/summary', () => ({ projects: [] }))
    route('GET', '/api/findings/groups', () => ({ by: 'file', total_groups: 2, groups: [
      { key: 'src/db.ts', total: 3, critical: 1, high: 2, medium: 0, low: 0, info: 0 },
      { key: 'minimist@1.2.5', total: 1, critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    ] }))
    const w = await mountIn(FindingsPage, { route: '/findings?group_by=file' })
    await settle()
    expect(callsTo('GET', '/api/findings/groups')[0]!.query).toMatchObject({ by: 'file', status: 'new,confirmed' })
    const text = document.body.querySelector('[data-testid="group-view"]')!.textContent!
    expect(text).toContain('2 groupes')
    expect(text).toContain('Critique 1')
    expect(text).toContain('3 au total')
    await click(document.body.querySelector('[data-testid="group-src/db.ts"]')!)
    await new Promise(r => setTimeout(r, 350))
    await settle()
    expect((w.vm as unknown as { filters: { q: string } }).filters.q).toBe('src/db.ts')
    expect(document.body.querySelector('[data-testid="group-view"]')).toBeNull()
    expect(callsTo('GET', '/api/findings').at(-1)!.query).toMatchObject({ q: 'src/db.ts' })
  })
})

describe('tendance du tableau de bord', () => {
  it('un projet par ligne, valeur du jour, graves et écart sur 30 jours', async () => {
    setUser('viewer')
    const days = Array.from({ length: 30 }, (_, i) => `2026-11-${String(i + 1).padStart(2, '0')}`)
    route('GET', '/api/findings/trend', () => ({ days, projects: [
      { project_id: 'a', project_name: 'Alpha', open: [...Array(29).fill(2), 5], severe: [...Array(29).fill(0), 1] },
      { project_id: 'b', project_name: 'Bêta', open: Array(30).fill(0), severe: Array(30).fill(0) },
    ] }))
    await mountIn(Trends)
    await settle()
    expect(callsTo('GET', '/api/findings/trend')[0]!.query).toEqual({ days: '30' })
    const row = document.body.querySelector('[data-testid="trend-a"]')!
    expect(row.textContent).toContain('Alpha')
    expect(row.textContent).toContain('1 graves')
    expect(row.textContent).toContain('+3')
    expect(row.querySelector('a')!.getAttribute('href')).toBe('/findings?project_id=a')
    // Un projet sans aucun résultat ouvert sur la période n'est pas affiché.
    expect(document.body.querySelector('[data-testid="trend-b"]')).toBeNull()
  })

  it('erreur : message actionnable', async () => {
    setUser('viewer')
    route('GET', '/api/findings/trend', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(Trends)
    await settle()
    expect(bodyText()).toContain('Cause probable')
  })
})

const P = {
  id: PROJECT, slug: 'app', name: 'equipe/app', source_kind: 'git', forge_id: null, forge_name: null, forge_kind: null,
  repo_full_name: null, repo_url: 'https://git.exemple.test/equipe/app.git', has_credential: false, credential_hint: null,
  credential_kind: null, ssh_known_hosts: null, upload_id: null, default_branch: 'trunk', tracked_branches: ['trunk'],
  schedule: 'on-commit', profile_id: 'p1', profile_slug: 'complet', gate_id: 'g1', gate_slug: 'defaut', spdx_license: null,
  ai_opt_out: false, detection: null, last_commit: null, last_polled_at: null, created_at: '2026-12-01T09:00:00Z', archived_at: null,
  last_scan: { id: 's1', number: 3, status: 'done', verdict: 'passed', queued_at: '2026-12-01T10:00:00Z' },
}

describe('liste des projets : lancement et actions rapides', () => {
  it('« Lancer une analyse » ouvre la modale avec la branche et le profil du projet', async () => {
    setUser('operator')
    route('GET', '/api/projects', () => ({ items: [P] }))
    route('GET', `/api/projects/${PROJECT}`, () => ({ project: P, choices: { profiles: [{ id: 'p1', slug: 'complet' }, { id: 'p2', slug: 'rapide' }, { id: 'p3', slug: 'vieux', archived: true }], gates: [] } }))
    route('POST', `/api/projects/${PROJECT}/scans`, () => ({ scan_id: 's9', number: 4, url: '/scans/s9', merged: false }))
    const w = await mountIn(ProjectsPage)
    await settle()
    await click(document.body.querySelector(`[data-testid="launch-${PROJECT}"]`)!)
    await settle()
    await click(button('Lancer'))
    expect(callsTo('POST', `/api/projects/${PROJECT}/scans`)[0]!.body).toEqual({ ref: 'trunk', profile: 'complet' })
    expect(navigate).toHaveBeenCalledWith('/scans/s9')
    const items = (w.findAllComponents({ name: 'UDropdownMenu' }).find(m => m.find(`[data-testid="quick-${PROJECT}"]`).exists())!.props('items') as { to: string }[][]).flat()
    expect(items.map(i => i.to)).toEqual([`/findings?project_id=${PROJECT}`, `/scans?project=${PROJECT}`, '/scans/s1', `/projects/${PROJECT}`])
  })

  it('lecteur : actions rapides sans bouton de lancement', async () => {
    setUser('viewer')
    route('GET', '/api/projects', () => ({ items: [P] }))
    await mountIn(ProjectsPage)
    await settle()
    expect(document.body.querySelector(`[data-testid="launch-${PROJECT}"]`)).toBeNull()
    expect(document.body.querySelector(`[data-testid="quick-${PROJECT}"]`)).not.toBeNull()
  })
})

describe('assistant d’ajout en trois étapes', () => {
  const current = () => document.body.querySelector('[data-testid="wizard-steps"] [aria-current="step"]')!.textContent!

  it('URL Git : test de connexion, branche proposée, première analyse lancée', async () => {
    setUser('operator')
    route('GET', '/api/forges', () => ({ items: [] }))
    route('POST', '/api/projects/test-connection', () => ({ ok: true, default_branch: 'trunk', branches: ['trunk', 'dev'] }))
    route('POST', '/api/projects', () => ({ project: P }))
    route('POST', `/api/projects/${PROJECT}/scans`, () => ({ scan_id: 's9', number: 1, url: '/scans/s9', merged: false }))
    await mountIn(NewProjectPage)
    await settle()
    expect(current()).toContain('1. Source')
    input(document.body.querySelector('input[placeholder^="https://"]')!, 'https://git.exemple.test/equipe/app.git')
    await settle()
    expect(current()).toContain('2. Connexion')
    await click(button('Tester la connexion'))
    expect(callsTo('POST', '/api/projects/test-connection')[0]!.body).toEqual({ url: 'https://git.exemple.test/equipe/app.git' })
    expect(bodyText()).toContain('Connexion réussie : 2 branches trouvées.')
    expect((document.body.querySelector('input[placeholder="main"]') as HTMLInputElement).value).toBe('trunk')
    expect(current()).toContain('3. Ajout')
    await click(button('Ajouter le projet'))
    expect(callsTo('POST', `/api/projects/${PROJECT}/scans`)[0]!.body).toEqual({ ref: 'trunk' })
    expect(navigate).toHaveBeenCalledWith('/scans/s9')
  })

  it('accès refusé : cause et action affichées ; sans première analyse, retour au projet', async () => {
    setUser('operator')
    route('GET', '/api/forges', () => ({ items: [] }))
    route('POST', '/api/projects/test-connection', () => apiFail(422, 'E_FORGE_AUTH'))
    route('POST', '/api/projects', () => ({ project: P }))
    await mountIn(NewProjectPage)
    await settle()
    input(document.body.querySelector('input[placeholder^="https://"]')!, 'https://git.exemple.test/equipe/app.git')
    await settle()
    await click(button('Tester la connexion'))
    expect(bodyText()).toContain('Cause probable')
    expect(bodyText()).toContain('jeton')
    const root = document.body.querySelector('[data-testid="first-scan"]')!
    await click(root.matches('button') ? root : root.querySelector('button[role="checkbox"]')!)
    await click(button('Ajouter le projet'))
    expect(callsTo('POST', `/api/projects/${PROJECT}/scans`)).toHaveLength(0)
    expect(navigate).toHaveBeenCalledWith(`/projects/${PROJECT}`)
  })
})
