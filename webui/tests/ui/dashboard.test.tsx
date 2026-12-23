// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tableau de bord migré vers React en 1.4.18 : santé globale, alertes,
// chiffres clés, projets les plus exposés, dernières analyses, état de
// l'appliance et tests de fumée, diagnostics IA. Ce qui demande une action
// passe en premier ; un lecteur ne voit aucune action.

import { act, fireEvent, render, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { pause } from '#ui/lib/helper-request'
import { translatePlural } from '#ui/lib/i18n'
import { useFormat } from '#ui/lib/format'
import { useLiveQuery } from '#ui/lib/useLiveQuery'
import { AiTaskPanel, SLOW_AFTER } from '#ui/components/AiTaskPanel'
import { actionLink } from '#ui/components/ApplianceDiagnosis'
import { diskTone, statusDot, tlsDaysLeft } from '#ui/components/dashboard/ApplianceSection'
import { scanState } from '#ui/components/dashboard/RecentScans'
import { ScoreRing, SegmentBar, Sparkline } from '#ui/components/viz'
import { apiFail, callsTo, Providers, renderApp, route, screen, session, settle, user } from './helpers'

const P1 = '11111111-1111-4111-8111-111111111111'
const P2 = '22222222-2222-4222-8222-222222222222'
const P3 = '33333333-3333-4333-8333-333333333333'
const S1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const S2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const S3 = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
const DIGEST = 'd'.repeat(64)

const reason = (code: string, level: 'warning' | 'critical', params: Record<string, string | number>, to: string) => ({ code, level, weight: 10, params, to })

function health(over: Record<string, unknown> = {}) {
  return {
    level: 'critical',
    score: 44,
    checks: Array.from({ length: 12 }, (_, i) => `c${i}`),
    generated_at: '2026-12-23T08:00:00Z',
    reasons: [
      reason('critical-findings', 'critical', { count: 2 }, '/findings?severity=critical'),
      reason('gates-failed', 'warning', { count: 1, total: 3 }, '/projects'),
      reason('feeds-stale', 'warning', { count: 1, names: 'trivy-db' }, '/catalog'),
      reason('tls-expiring', 'warning', { days: 1 }, '/system/tls'),
      reason('backup-none', 'warning', {}, '/backups'),
    ],
    ...over,
  }
}

function project(id: string, name: string, over: Record<string, unknown> = {}) {
  return { id, slug: name, name, verdict: 'passed', verdict_at: '2026-12-23T07:00:00Z', open: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, ...over }
}
function scan(id: string, number: number, over: Record<string, unknown> = {}) {
  return {
    id, project_id: P1, project_name: 'api-paiement', number, trigger: 'manual', ref: 'main', profile: 'complet', status: 'done', verdict: 'passed',
    queued_at: '2026-12-23T07:00:00Z', started_at: '2026-12-23T07:01:00Z', finished_at: '2026-12-23T07:05:00Z', ...over,
  }
}

function overview(over: Record<string, unknown> = {}) {
  return {
    generated_at: '2026-12-23T08:00:00Z',
    findings: { open: 1234, critical: 2, high: 1, medium: 30, low: 1200, info: 1, secrets: 0, malicious: 0 },
    projects: { total: 11, passed: 1, failed: 1, inconclusive: 0, never: 9 },
    scans: { running: 1, queued: 2, done_24h: 14, error_24h: 0 },
    top_projects: [
      project(P1, 'api-paiement', { verdict: 'failed', open: 37, critical: 2, high: 1 }),
      project(P2, 'boutique-web', { open: 5 }),
      project(P3, 'infra', { verdict: null, verdict_at: null }),
    ],
    recent_scans: [
      scan(S1, 128, { status: 'running', verdict: null, finished_at: null }),
      scan(S2, 77, { verdict: 'failed', ref: 'v2.4.0' }),
      scan(S3, 31, { status: 'error', verdict: null }),
    ],
    ...over,
  }
}

const DAYS = Array.from({ length: 30 }, (_, i) => `2026-11-${String(i + 1).padStart(2, '0')}`)
function trend() {
  return { days: DAYS, projects: [
    { project_id: P1, project_name: 'api-paiement', open: [...Array<number>(29).fill(24), 37], severe: [...Array<number>(29).fill(0), 3] },
    { project_id: P2, project_name: 'boutique-web', open: [...Array<number>(29).fill(9), 5], severe: Array<number>(30).fill(0) },
    { project_id: P3, project_name: 'infra', open: Array<number>(30).fill(0), severe: Array<number>(30).fill(0) },
  ] }
}

function state(over: Record<string, unknown> = {}) {
  return {
    available: true,
    console_version: '1.4.18',
    state: {
      generated_at: '2026-12-23T08:00:00Z',
      appliance: { fqdn: 'analyse.exemple.test', version: '1.4.18', cpu_count: 4, memory_mb: 8192 },
      tls: { mode: 'internal', subject_alt_names: ['analyse.exemple.test'], not_before: '2026-11-01T00:00:00Z', not_after: '2099-01-01T00:00:00Z', fingerprint_sha256: 'aabb', ca_fingerprint_sha256: '0011' },
      firewall: { loaded: true, admin_networks: ['192.0.2.0/24'] },
      services: { 'scanoria-worker.service': 'active', 'nginx.service': 'failed', 'postgresql.service': 'activating' },
      disks: [{ mount: '/', size_mb: 40960, avail_mb: 30720 }, { mount: '/var', size_mb: 204800, avail_mb: 10240 }],
      selftest: { status: 'pass', finished_at: '2026-12-22T03:00:00Z' },
      update: { available: true, latest_version: '1.4.19' },
      ...over,
    },
  }
}

/** Toutes les lectures de la page, avec des données cohérentes entre elles. */
function page(over: { health?: unknown, overview?: unknown, trend?: unknown, state?: unknown, veille?: unknown } = {}) {
  route('GET', '/api/dashboard/health', () => over.health ?? health())
  route('GET', '/api/dashboard/overview', () => over.overview ?? overview())
  route('GET', '/api/findings/trend', () => over.trend ?? trend())
  route('GET', '/api/veille', () => over.veille ?? { total: 3, items: [] })
  route('GET', '/api/state', () => over.state ?? state())
  route('GET', '/api/components/exposures', () => ({ items: [] }))
  route('GET', '/api/vigilance', () => ({ alerts: [], canaries: { failing: [] } }))
}

/** Largeur d'écran simulée pour les requêtes média de la page. */
function screenWidth(px: number) {
  vi.stubGlobal('matchMedia', (query: string) => {
    const min = Number(/min-width:\s*(\d+)px/.exec(query)?.[1] ?? 0)
    return { matches: px >= min, media: query, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false }
  })
}

const text = (id: string) => screen.getByTestId(id).textContent ?? ''
const href = (el: Element | null) => el?.getAttribute('href')
const linkIn = (id: string) => screen.getByTestId(id).querySelector('a')

beforeEach(() => {
  vi.spyOn(pause, 'wait').mockResolvedValue()
  screenWidth(1440)
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('santé globale', () => {
  it('état, score, trois raisons avec lien, puis les autres à la demande, accordées en nombre', async () => {
    page()
    await renderApp('/')
    const card = screen.getByTestId('health-card')
    expect(card.getAttribute('data-level')).toBe('critical')
    expect(text('health-level')).toBe('Critique')
    expect(text('health-score')).toBe('44')
    expect(screen.getByTestId('score-ring').getAttribute('aria-label')).toBe('Score de santé : 44 sur 100')
    expect(card.textContent).toContain('5 points à traiter sur 12 contrôles')

    expect(text('health-reason-critical-findings')).toContain('2 résultats critiques à corriger')
    expect(href(linkIn('health-reason-critical-findings'))).toBe('/findings?severity=critical')
    expect(text('health-reason-gates-failed')).toContain('1 projet sur 3 refusé par son quality gate')
    expect(text('health-reason-feeds-stale')).toContain('1 base de vulnérabilités pas à jour : trivy-db')
    expect(screen.queryByTestId('health-reason-tls-expiring')).toBeNull()

    const more = screen.getByTestId('health-more')
    expect(more.textContent).toContain('Voir les 2 autres points')
    expect(more.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(more)
    expect(text('health-reason-tls-expiring')).toContain('Certificat TLS à renouveler dans 1 jour')
    expect(text('health-reason-backup-none')).toContain('Aucune destination de sauvegarde configurée')
    expect(screen.getByTestId('health-more').textContent).toContain('Masquer les autres points')
    fireEvent.click(screen.getByTestId('health-more'))
    expect(screen.queryByTestId('health-reason-tls-expiring')).toBeNull()
  })

  it('tout va bien : aucun point, phrase rassurante ; une seule raison en plus au singulier', async () => {
    page({ health: health({ level: 'good', score: 100, reasons: [] }) })
    const r = await renderApp('/')
    expect(text('health-level')).toBe('Bonne')
    expect(text('health-card')).toContain('12 contrôles, aucun point à traiter')
    expect(text('health-card')).toContain('rien ne demande d’action')
    expect(screen.queryByTestId('health-more')).toBeNull()
    r.unmount()

    page({ health: health({ level: 'warning', score: 80, reasons: health().reasons.slice(1) }) })
    await renderApp('/')
    expect(text('health-level')).toBe('À surveiller')
    expect(screen.getByTestId('health-more').textContent).toContain('Voir l’autre point')
  })

  it('lecture impossible : message sobre ; après un succès, la dernière valeur reste et se dit périmée', async () => {
    page()
    route('GET', '/api/dashboard/health', () => apiFail(500, 'E_INTERNAL'))
    const r = await renderApp('/')
    expect(text('health-failed')).toContain('Santé globale indisponible pour le moment.')
    expect(screen.queryByTestId('health-card')).toBeNull()
    r.unmount()

    page()
    await renderApp('/')
    expect(text('health-level')).toBe('Critique')
    route('GET', '/api/dashboard/health', () => apiFail(500, 'E_INTERNAL'))
    fireEvent.click(screen.getByTestId('dashboard-refresh'))
    await settle()
    expect(text('health-level')).toBe('Critique')
    expect(text('health-stale')).toContain('Actualisation impossible, état du')
  })
})

describe('chiffres clés', () => {
  it('quatre tuiles qui mènent à leur page, valeurs formatées et légendes accordées', async () => {
    page()
    await renderApp('/')
    expect(text('figure-findings-value')).toBe('1\u202f234')
    expect(text('figure-findings')).toContain('2 critiques, 1 de gravité haute')
    expect(href(linkIn('figure-findings'))).toBe('/findings')
    const bar = screen.getByTestId('figure-findings-bar')
    expect([...bar.querySelectorAll('[data-segment]')].map(s => s.getAttribute('data-segment'))).toEqual(['critical', 'high', 'medium', 'low', 'info'])
    expect(bar.getAttribute('aria-label')).toContain('30 de gravité moyenne')

    expect(text('figure-projects-value')).toBe('11')
    expect(text('figure-projects')).toContain('1 refusé, 1 accepté, 9 sans verdict')
    expect([...screen.getByTestId('figure-projects-bar').querySelectorAll('[data-segment]')].map(s => s.getAttribute('data-segment'))).toEqual(['failed', 'passed', 'never'])
    expect(href(linkIn('figure-projects'))).toBe('/projects')

    expect(text('figure-scans-value')).toBe('14')
    expect(text('figure-scans')).toContain('1 en cours, 2 en attente')
    expect(href(linkIn('figure-scans'))).toBe('/scans')

    expect(text('figure-advisories-value')).toBe('3')
    expect(text('figure-advisories')).toContain('Avis de veille qui touchent vos projets')
    expect(href(linkIn('figure-advisories'))).toBe('/veille?days=7&risk=high')
    expect(callsTo('GET', '/api/veille')[0]!.url).toContain('days=7')
  })

  it('cas calmes : rien à corriger, tous acceptés, aucune analyse, aucun avis', async () => {
    page({
      overview: overview({
        findings: { open: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, secrets: 0, malicious: 0 },
        projects: { total: 2, passed: 2, failed: 0, inconclusive: 0, never: 0 },
        scans: { running: 0, queued: 0, done_24h: 0, error_24h: 0 },
      }),
      veille: { total: 0, items: [] },
    })
    await renderApp('/')
    expect(text('figure-findings')).toContain('Rien à corriger')
    expect(screen.getByTestId('figure-findings-bar').querySelectorAll('[data-segment]')).toHaveLength(0)
    expect(text('figure-projects')).toContain('Tous acceptés par leur quality gate')
    expect(text('figure-scans')).toContain('Aucune analyse en cours')
    expect(text('figure-advisories')).toContain('Aucun avis à haut risque ne touche vos projets')
  })

  it('résultats sans critique ni élevé ; analyses en erreur ; veille illisible : un tiret, jamais zéro', async () => {
    page({ overview: overview({
      findings: { open: 4, critical: 0, high: 0, medium: 4, low: 0, info: 0, secrets: 0, malicious: 0 },
      scans: { running: 0, queued: 0, done_24h: 3, error_24h: 2 },
    }) })
    route('GET', '/api/veille', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/')
    expect(text('figure-findings')).toContain('Aucun critique ni de gravité haute')
    expect(text('figure-scans')).toContain('2 en erreur')
    expect(text('figure-advisories-value')).toBe('—')
    expect(text('figure-advisories')).toContain('Veille indisponible pour le moment')
  })

  it('veille tronquée : le chiffre est un minimum', async () => {
    page({ veille: { total: 12, truncated: true, items: [] } })
    await renderApp('/')
    expect(text('figure-advisories-value')).toBe('12+')
    expect(linkIn('figure-advisories')!.getAttribute('aria-label') ?? text('figure-advisories')).toContain('12+')
  })

  it('en anglais', async () => {
    page()
    await renderApp('/', { locale: 'en', user: user('viewer', { locale: 'en' }) })
    expect(text('health-level')).toBe('Critical')
    expect(text('figure-findings-value')).toBe('1,234')
    expect(text('figure-findings')).toContain('2 critical, 1 high')
    expect(text('health-reason-critical-findings')).toContain('2 critical findings')
  })
})

describe('projets les plus exposés et dernières analyses', () => {
  it('une ligne par projet : verdict, gravités, tendance et écart ; le reste est compté', async () => {
    page()
    await renderApp('/')
    const panel = screen.getByTestId('dashboard-projects')
    const rows = [...panel.querySelectorAll('[data-testid^="project-"]')].filter(e => e.getAttribute('data-testid') !== 'project-open')
    expect(rows.map(r => r.getAttribute('data-testid'))).toEqual([`project-${P1}`, `project-${P2}`, `project-${P3}`])

    const first = screen.getByTestId(`project-${P1}`)
    expect(first.textContent).toContain('api-paiement')
    expect(first.textContent).toContain('Refusé')
    expect(first.textContent).toContain('2 critiques, 1 de gravité haute')
    expect(href(first.querySelector('a'))).toBe(`/findings?project_id=${P1}`)
    expect(within(first).getByTestId('project-open').textContent).toBe('37')
    expect(within(first).getByTestId('trend-delta').textContent).toBe('+13')
    const spark = within(first).getByTestId('sparkline')
    expect(spark.getAttribute('aria-label')).toBe('api-paiement : 37 résultats ouverts aujourd’hui, dont 3 critiques ou élevés')
    expect(spark.querySelector('[data-series="severe"]')).not.toBeNull()

    const second = screen.getByTestId(`project-${P2}`)
    expect(second.textContent).toContain('Accepté')
    expect(within(second).getByTestId('trend-delta').textContent).toBe('-4')
    // Aucune série grave : pas de trait rouge posé sur l'axe.
    expect(within(second).getByTestId('sparkline').querySelector('[data-series="severe"]')).toBeNull()

    const third = screen.getByTestId(`project-${P3}`)
    expect(third.textContent).toContain('Sans verdict')
    // Aucun résultat ouvert sur la période : pas de courbe plate.
    expect(within(third).queryByTestId('sparkline')).toBeNull()
    expect(within(third).getByTestId('trend-delta').textContent).toBe('0')

    expect(panel.textContent).toContain('et 8 autres projets.')
    expect(href(within(panel).getByRole('link', { name: 'Tous les projets' }))).toBe('/projects')
    expect(callsTo('GET', '/api/findings/trend')[0]!.url).toContain('days=30')
  })

  it('survol d’un jour de la courbe : repère et valeurs du jour, effacés à la sortie', async () => {
    page()
    await renderApp('/')
    const spark = within(screen.getByTestId(`project-${P1}`)).getByTestId('sparkline')
    expect(screen.queryByTestId('trend-point')).toBeNull()
    fireEvent.mouseEnter(spark.querySelector('[data-point="29"]')!)
    expect(text('trend-point')).toBe('api-paiement, 30 nov. : 37 ouverts, dont 3 critiques ou élevés')
    expect(within(spark).getByTestId('sparkline-cursor')).not.toBeNull()
    expect(spark.querySelector('[data-point="0"] title')!.textContent).toBe('api-paiement, 1 nov. : 24 ouverts, dont 0 critiques ou élevés')
    fireEvent.mouseLeave(spark)
    expect(screen.queryByTestId('trend-point')).toBeNull()
    expect(within(spark).queryByTestId('sparkline-cursor')).toBeNull()
  })

  it('la liste s’affiche sans la tendance ; écran étroit : ni courbe ni légende', async () => {
    page()
    route('GET', '/api/findings/trend', () => apiFail(500, 'E_INTERNAL'))
    const r = await renderApp('/')
    expect(within(screen.getByTestId(`project-${P1}`)).getByTestId('project-open').textContent).toBe('37')
    expect(screen.queryByTestId('sparkline')).toBeNull()
    expect(screen.queryByTestId('trend-delta')).toBeNull()
    expect(text('trend-unavailable')).toBe('Tendance sur 30 jours illisible pour le moment.')
    r.unmount()

    screenWidth(390)
    page()
    await renderApp('/')
    expect(screen.queryByTestId('sparkline')).toBeNull()
    expect(text('dashboard-projects')).not.toContain('Résultats ouverts')
    expect(within(screen.getByTestId(`project-${P1}`)).getByTestId('trend-delta').textContent).toBe('+13')
  })

  it('dernières analyses : état ou verdict, référence, ancienneté et lien', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-12-23T08:00:00Z'))
    page()
    await renderApp('/')
    const running = screen.getByTestId(`scan-${S1}`)
    expect(running.getAttribute('data-state')).toBe('running')
    expect(running.textContent).toContain('api-paiement n° 128')
    expect(running.textContent).toContain('En cours, main')
    expect(running.textContent).toContain('il y a 59 minutes')
    expect(href(running.querySelector('a'))).toBe(`/scans/${S1}`)
    const failed = screen.getByTestId(`scan-${S2}`)
    expect(failed.getAttribute('data-state')).toBe('failed')
    expect(failed.textContent).toContain('Refusé, v2.4.0')
    expect(failed.textContent).toContain('il y a 55 minutes')
    const error = screen.getByTestId(`scan-${S3}`)
    expect(error.getAttribute('data-state')).toBe('error')
    expect(error.textContent).toContain('En erreur, main')
    expect(href(within(screen.getByTestId('dashboard-scans')).getByRole('link', { name: 'Toutes les analyses' }))).toBe('/scans')
  })

  it('aucune analyse encore : phrase plutôt qu’une liste vide', async () => {
    page({ overview: overview({ recent_scans: [] }) })
    await renderApp('/')
    expect(text('dashboard-scans')).toContain('Aucune analyse pour l’instant.')
  })
})

describe('premiers pas et erreurs', () => {
  it('aucun projet : premiers pas à la place des chiffres, actions pour un opérateur seulement', async () => {
    const none = overview({ projects: { total: 0, passed: 0, failed: 0, inconclusive: 0, never: 0 }, top_projects: [], recent_scans: [] })
    page({ overview: none })
    const r = await renderApp('/', { user: user('operator') })
    const empty = screen.getByTestId('dashboard-empty')
    expect(empty.textContent).toContain('Aucun projet pour l’instant')
    expect(empty.textContent).toContain('Ajoutez un dépôt Git ou une archive')
    expect(href(within(empty).getByRole('link', { name: 'Ajouter un projet' }))).toBe('/projects/new')
    expect(href(within(empty).getByRole('link', { name: 'Ouvrir le catalogue' }))).toBe('/catalog')
    expect(screen.queryByTestId('figures')).toBeNull()
    expect(screen.queryByTestId('dashboard-projects')).toBeNull()
    // La santé et l'appliance restent affichées.
    expect(screen.getByTestId('health-card')).not.toBeNull()
    expect(screen.getByTestId('dashboard-appliance')).not.toBeNull()
    r.unmount()

    page({ overview: none })
    await renderApp('/')
    expect(text('dashboard-empty')).toContain('dès qu’un opérateur aura ajouté un projet')
    expect(within(screen.getByTestId('dashboard-empty')).queryByRole('link')).toBeNull()
  })

  it('chiffres illisibles : message dans la page, le reste s’affiche', async () => {
    page()
    route('GET', '/api/dashboard/overview', () => apiFail(500, 'E_INTERNAL'))
    const { container } = await renderApp('/')
    expect(container.textContent).toContain('Les chiffres du tableau de bord sont illisibles pour le moment.')
    expect(screen.queryByTestId('figures')).toBeNull()
    expect(screen.queryByTestId('figures-loading')).toBeNull()
    expect(screen.getByTestId('health-card')).not.toBeNull()
    expect(screen.getByTestId('dashboard-appliance')).not.toBeNull()
  })

  it('état de l’appliance illisible ou non publié : signalé, sans bloc appliance', async () => {
    page()
    route('GET', '/api/state', () => apiFail(500, 'E_INTERNAL'))
    const r = await renderApp('/')
    expect(r.container.textContent).toContain('Impossible de lire l’état de l’appliance.')
    expect(screen.queryByTestId('dashboard-appliance')).toBeNull()
    expect(screen.getByTestId('figures')).not.toBeNull()
    r.unmount()

    page({ state: { available: false, reason: 'stale', age_seconds: 600, console_version: '1.4.18' } })
    const s = await renderApp('/')
    expect(s.container.textContent).toContain('600')
    expect(screen.queryByTestId('dashboard-appliance')).toBeNull()
  })

  it('en attendant les réponses : squelettes, puis le contenu', async () => {
    let release: (v: unknown) => void = () => {}
    page()
    route('GET', '/api/dashboard/health', () => health())
    vi.stubGlobal('fetch', vi.fn(() => new Promise((resolve) => {
      release = resolve
    })))
    await renderApp('/')
    expect(screen.getByTestId('health-loading')).not.toBeNull()
    expect(screen.getByTestId('figures-loading')).not.toBeNull()
    expect(screen.getByTestId('lists-loading')).not.toBeNull()
    release(new Response('{}', { status: 500 }))
  })

  it('Actualiser relit tout', async () => {
    page()
    await renderApp('/', { user: user('admin') })
    route('GET', '/api/backups', () => ({ health: { state: 'ok', last_success_at: null, last_restore_test_at: null, failed: [] } }))
    const before = (url: string) => callsTo('GET', url).length
    const counts = ['/api/dashboard/health', '/api/dashboard/overview', '/api/findings/trend', '/api/veille', '/api/state', '/api/components/exposures', '/api/vigilance', '/api/ai/appliance/subjects'].map(u => [u, before(u)] as const)
    route('GET', '/api/dashboard/overview', () => overview({ findings: { open: 7, critical: 0, high: 0, medium: 7, low: 0, info: 0, secrets: 0, malicious: 0 } }))
    fireEvent.click(screen.getByTestId('dashboard-refresh'))
    await settle()
    for (const [u, n] of counts) expect([u, callsTo('GET', u).length]).toEqual([u, n + 1])
    expect(text('figure-findings-value')).toBe('7')
  })
})

describe('alertes', () => {
  const exposure = (over: Record<string, unknown> = {}) => ({
    project: { id: P1, slug: 'alpha', name: 'Projet alpha' }, at: '2026-12-23T06:00:00Z', scan_id: S1, count: 2, malicious: 0, kev: 1, critical: 1, high: 2, ...over,
  })

  it('aucune alerte : rien à l’écran ; un lecteur ne lit pas les sauvegardes', async () => {
    page()
    await renderApp('/')
    expect(screen.queryByTestId('dashboard-alerts')).toBeNull()
    expect(callsTo('GET', '/api/backups')).toHaveLength(0)
  })

  it('projets nouvellement touchés, modules vulnérables, canaris : une ligne chacun, avec liens', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-12-23T08:00:00Z'))
    page()
    route('GET', '/api/components/exposures', () => ({ items: [exposure(), exposure({ project: { id: P2, slug: 'beta', name: 'Projet bêta' }, scan_id: null, malicious: 1, kev: 0, critical: 0, high: 0 })] }))
    route('GET', '/api/vigilance', () => ({
      alerts: [
        { subject: 'module:trivy', update_available: '0.70.0', critical: 1, high: 2, total: 3 },
        { subject: 'console', update_available: '1.4.19', critical: 0, high: 1, total: 1 },
      ],
      canaries: { failing: ['gitleaks', 'osv-scanner'] },
    }))
    await renderApp('/')
    const exposures = screen.getByTestId('exposure-banner')
    expect(exposures.getAttribute('data-tone')).toBe('error')
    expect(exposures.textContent).toContain('2 projets nouvellement touchés après la mise à jour des bases')
    expect(exposures.textContent).toContain('1 vulnérabilité exploitée (KEV), 1 critique, 2 élevées')
    expect(exposures.textContent).toContain('1 paquet malveillant')
    expect(exposures.textContent).toContain('il y a 2 heures')
    expect(href(within(exposures).getByRole('link', { name: 'Projet alpha' }))).toBe(`/scans/${S1}`)
    expect(href(within(exposures).getByRole('link', { name: 'Projet bêta' }))).toBe(`/projects/${P2}`)

    const vulns = screen.getByTestId('vigilance-vuln-banner')
    expect(vulns.getAttribute('data-tone')).toBe('error')
    expect(vulns.textContent).toContain('2 éléments de l’appliance vulnérables, mise à jour disponible')
    expect(href(within(vulns).getByRole('link', { name: 'trivy' }))).toBe('/catalog/trivy')
    expect(href(within(vulns).getByRole('link', { name: 'Console' }))).toBe('/updates')

    const canaries = screen.getByTestId('vigilance-canary-banner')
    expect(canaries.textContent).toContain('Canari en échec sur 2 modules')
    expect(href(within(canaries).getByRole('link', { name: 'gitleaks' }))).toBe('/catalog/gitleaks')
    expect(screen.queryByTestId('backup-banner')).toBeNull()
  })

  it('tons moins graves et lecture en échec ignorée', async () => {
    page()
    route('GET', '/api/components/exposures', () => ({ items: [exposure()] }))
    route('GET', '/api/vigilance', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/')
    expect(screen.getByTestId('exposure-banner').getAttribute('data-tone')).toBe('warning')
    expect(text('exposure-banner')).toContain('1 projet nouvellement touché')
    expect(screen.queryByTestId('vigilance-vuln-banner')).toBeNull()
    expect(screen.queryByTestId('vigilance-canary-banner')).toBeNull()
  })

  it('une relecture en échec garde les alertes déjà affichées', async () => {
    page()
    route('GET', '/api/components/exposures', () => ({ items: [exposure()] }))
    route('GET', '/api/vigilance', () => ({ alerts: [], canaries: { failing: ['gitleaks'] } }))
    await renderApp('/')
    expect(screen.getByTestId('exposure-banner')).not.toBeNull()
    route('GET', '/api/components/exposures', () => apiFail(500, 'E_INTERNAL'))
    route('GET', '/api/vigilance', () => apiFail(500, 'E_INTERNAL'))
    fireEvent.click(screen.getByTestId('dashboard-refresh'))
    await settle()
    expect(screen.getByTestId('exposure-banner')).not.toBeNull()
    expect(screen.getByTestId('vigilance-canary-banner')).not.toBeNull()
    // Une relecture réussie et vide les retire.
    route('GET', '/api/components/exposures', () => ({ items: [] }))
    route('GET', '/api/vigilance', () => ({ alerts: [], canaries: { failing: [] } }))
    fireEvent.click(screen.getByTestId('dashboard-refresh'))
    await settle()
    expect(screen.queryByTestId('dashboard-alerts')).toBeNull()
  })

  it('sauvegardes, pour un administrateur : échec, état à corriger, rien si saines ou externes', async () => {
    const backups = (h: Record<string, unknown>) => route('GET', '/api/backups', () => ({ health: { state: 'ok', last_success_at: null, last_restore_test_at: null, failed: [], ...h } }))
    page()
    backups({ state: 'failed', failed: ['nas', 's3'], last_success_at: '2026-12-20T01:20:00Z' })
    let r = await renderApp('/', { user: user('admin') })
    let banner = screen.getByTestId('backup-banner')
    expect(banner.getAttribute('data-backup-banner')).toBe('failed')
    expect(banner.textContent).toContain('nas, s3')
    expect(banner.textContent).toContain('2026')
    expect(href(banner.querySelector('a'))).toBe('/backups')
    r.unmount()

    page()
    backups({ state: 'untested' })
    r = await renderApp('/', { user: user('admin') })
    banner = screen.getByTestId('backup-banner')
    expect(banner.getAttribute('data-backup-banner')).toBe('untested')
    expect(banner.textContent).toContain('30 jours')
    r.unmount()

    for (const s of ['ok', 'external']) {
      page()
      backups({ state: s })
      r = await renderApp('/', { user: user('admin') })
      expect(screen.queryByTestId('dashboard-alerts')).toBeNull()
      r.unmount()
    }

    page()
    route('GET', '/api/backups', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/', { user: user('admin') })
    expect(screen.queryByTestId('dashboard-alerts')).toBeNull()
  })
})

describe('appliance', () => {
  it('identité, mise à jour disponible, certificat, pare-feu, services et disques', async () => {
    page()
    await renderApp('/')
    const identity = screen.getByTestId('appliance-identity')
    expect(identity.textContent).toContain('analyse.exemple.test')
    expect(identity.textContent).toContain('1.4.18')
    expect(text('update-available')).toBe('Version 1.4.19 disponible')
    expect(href(screen.getByTestId('update-available').closest('a'))).toBe('/updates')
    expect(identity.textContent).toContain('4 vCPU, 8192 Mo')
    expect(text('update-check')).toBe('Aucune recherche effectuée')
    expect(identity.textContent).toContain('Expire le')
    expect(href(within(identity).getByRole('link', { name: /Expire le/ }))).toBe('/system/tls')
    expect(identity.textContent).toContain('Règles chargées')

    const services = screen.getByTestId('appliance-services')
    expect([...services.querySelectorAll('[data-testid^="service-"]')].map(e => e.getAttribute('data-testid'))).toEqual(['service-nginx.service', 'service-postgresql.service', 'service-scanoria-worker.service'])
    expect(text('service-nginx.service')).toContain('nginx')
    expect(text('service-nginx.service')).toContain('en échec')
    expect(text('service-scanoria-worker.service')).toContain('actif')
    expect(services.textContent).toContain('/ : 30 Go libres sur 40 Go')
    expect(services.textContent).toContain('/var : 10 Go libres sur 200 Go')

    const selftest = screen.getByTestId('appliance-selftest')
    expect(selftest.textContent).toContain('Réussi')
    expect(selftest.textContent).toContain('Dernier passage le')
    // Lecteur : aucun lancement possible.
    expect(within(selftest).queryByRole('button', { name: 'Lancer les tests' })).toBeNull()
    expect(text('state-date')).toContain('2026')
  })

  it('appliance à jour, pare-feu non chargé, tests jamais lancés, service système occupé', async () => {
    page({ state: state({
      update: { available: false, last_check_at: '2026-12-23T03:00:00Z' },
      firewall: { loaded: false, admin_networks: [] },
      selftest: undefined,
      services: undefined,
      disks: undefined,
      appliance: { fqdn: null, version: '1.4.18', previous_version: '1.4.17' },
      helper: { busy: true, current: { type: 'install-module', step: 'pull' } },
    }) })
    await renderApp('/')
    const identity = screen.getByTestId('appliance-identity')
    expect(identity.textContent).toContain('À jour')
    expect(text('update-check')).toMatch(/^Version précédente : 1\.4\.17Dernière recherche : .*2026/)
    expect(identity.textContent).toContain('Règles non chargées')
    expect(identity.textContent).not.toContain('vCPU')
    expect(screen.queryByTestId('update-available')).toBeNull()
    expect(text('appliance-selftest')).toContain('Jamais lancés')
    expect(text('helper-busy')).toContain('Service système occupé : install-module')
  })

  it('administrateur : lance les tests de fumée par une demande au service root, puis relit l’état', async () => {
    page()
    route('POST', '/api/system/selftest', () => ({ request_id: 'r1' }))
    route('GET', '/api/requests/r1', () => ({ id: 'r1', type: 'selftest', step: null, message: null, output: null, status: 'ok', code: 'OK' }))
    await renderApp('/', { user: user('admin') })
    const selftest = screen.getByTestId('appliance-selftest')
    const stateReads = callsTo('GET', '/api/state').length
    const healthReads = callsTo('GET', '/api/dashboard/health').length
    fireEvent.click(within(selftest).getByRole('button', { name: 'Lancer les tests' }))
    await settle()
    expect(callsTo('POST', '/api/system/selftest')[0]!.body).toEqual({ quick: true })
    expect(callsTo('GET', '/api/state').length).toBeGreaterThan(stateReads)
    expect(callsTo('GET', '/api/dashboard/health').length).toBeGreaterThan(healthReads)

    fireEvent.click(within(selftest).getByLabelText('Rapides seulement'))
    fireEvent.click(within(selftest).getByRole('button', { name: 'Lancer les tests' }))
    await settle()
    expect(callsTo('POST', '/api/system/selftest')[1]!.body).toEqual({ quick: false })
  })
})

describe('diagnostic IA de l’appliance', () => {
  const PATH = '/api/ai/appliance/diagnosis'
  const done = (over: Record<string, unknown> = {}) => ({
    enabled: true, opt_out: false,
    task: {
      id: 't1', status: 'done', locale: 'fr', error: null, model: 'modele-local:8b', model_digest: DIGEST, generated_at: '2026-12-23T07:00:00Z',
      output: { cause: 'disk-full', summary: 'Le disque /var est presque plein.', explanation: 'Les images des modules occupent la place.', steps: ['Retirer un module inutilisé', 'Relancer les tests'], action: 'rerun-selftest', action_reason: 'Pour vérifier.', module: null },
      ...over,
    },
  })

  it('administrateur avec connecteur : sujets d’alerte listés, sortie marquée IA, action en lien, retour possible', async () => {
    page()
    route('GET', '/api/ai/appliance/subjects', () => ({ enabled: true, subjects: ['alert:disk:var', 'selftest:last', 'update:7'] }))
    route('GET', PATH, c => (c.url.includes('alert%3Adisk%3Avar') ? done() : { enabled: true, opt_out: false, task: null }))
    route('POST', '/api/ai/feedback', () => ({}))
    await renderApp('/', { user: user('admin') })
    const list = screen.getByTestId('dashboard-diagnoses')
    expect(list.textContent).toContain('Diagnostic IA : disque /var presque plein')
    expect(list.textContent).not.toContain('mise à jour n° 7')
    expect(text('ai-mark')).toContain('modele-local:8b (dddddddddddd)')
    const out = within(list).getByTestId('ai-appliance-diagnosis')
    expect(out.textContent).toContain('Le disque /var est presque plein.')
    expect(out.textContent).toContain('1. Retirer un module inutilisé')
    expect(out.textContent).toContain('2. Relancer les tests')
    expect(out.textContent).toContain('Pour vérifier.')
    expect(href(within(screen.getByTestId('ai-appliance-action')).getByRole('link'))).toBe('/')
    fireEvent.click(within(list).getByRole('button', { name: 'Utile' }))
    await settle()
    expect(callsTo('POST', '/api/ai/feedback')[0]!.body).toEqual({ task_id: 't1', vote: 1 })

    // Dernier selftest : rien encore, la demande part au clic puis la sortie est relue.
    const selftest = screen.getByTestId('appliance-selftest')
    expect(selftest.textContent).toContain('Diagnostic IA : dernier selftest')
    route('POST', PATH, () => ({}))
    let reads = 0
    route('GET', PATH, () => (++reads === 1
      ? { enabled: true, opt_out: false, task: { ...done().task, status: 'running', output: null } }
      : done({ output: { cause: 'unknown', summary: 'Rien à signaler.', explanation: '', steps: [], action: 'none' } })))
    vi.useFakeTimers()
    fireEvent.click(within(selftest).getByRole('button', { name: 'Expliquer avec l’IA' }))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10)
    })
    expect(callsTo('POST', PATH)[0]!.body).toEqual({ subject_id: 'selftest:last', locale: 'fr' })
    expect(within(selftest).getByTestId('ai-pending')).not.toBeNull()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100)
    })
    vi.useRealTimers()
    await settle()
    expect(within(selftest).getByTestId('ai-appliance-diagnosis').textContent).toContain('Rien à signaler.')
    expect(within(selftest).queryByTestId('ai-appliance-action')).toBeNull()
  })

  it('erreur, tâche écartée, sortie périmée', async () => {
    page()
    route('GET', '/api/ai/appliance/subjects', () => ({ enabled: true, subjects: ['alert:tls-expiry', 'alert:service:nginx', 'alert:update-rollback'] }))
    route('GET', PATH, (c) => {
      if (c.url.includes('tls-expiry')) return { enabled: true, opt_out: false, task: { ...done().task, status: 'error', error: 'timeout', output: null } }
      if (c.url.includes('service')) return { enabled: true, opt_out: false, task: { ...done().task, status: 'skipped', error: 'inconnue', output: null } }
      return done({ stale: true, output: { cause: 'update-failed', summary: 'Retour arrière en échec.', explanation: '', steps: [], action: 'retry-install', module: 'trivy' } })
    })
    route('POST', PATH, () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/', { user: user('admin') })
    const panels = screen.getAllByTestId('ai-panel-diagnose-appliance')
    expect(panels).toHaveLength(3)
    const [tls, service, rollback] = panels as [HTMLElement, HTMLElement, HTMLElement]
    expect(tls.textContent).toContain('certificat')
    expect(within(tls).getByRole('button', { name: 'Réessayer' })).not.toBeNull()
    expect(service.textContent).toContain('nginx')
    expect(within(service).queryByRole('button', { name: 'Réessayer' })).toBeNull()
    expect(href(within(rollback).getByTestId('ai-appliance-action').querySelector('a'))).toBe('/catalog/trivy')
    expect(within(rollback).getByRole('button', { name: 'Réessayer' })).not.toBeNull()
    fireEvent.click(within(tls).getByRole('button', { name: 'Réessayer' }))
    await settle()
    expect(callsTo('POST', PATH)).toHaveLength(1)
  })

  it('rien sans connecteur, pour un projet exclu, ni pour un non-administrateur', async () => {
    page()
    route('GET', '/api/ai/appliance/subjects', () => ({ enabled: false, subjects: ['alert:disk:var'] }))
    let r = await renderApp('/', { user: user('admin') })
    expect(screen.queryByTestId('dashboard-diagnoses')).toBeNull()
    r.unmount()

    page()
    route('GET', '/api/ai/appliance/subjects', () => ({ enabled: true, subjects: ['alert:disk:root'] }))
    route('GET', PATH, () => ({ enabled: true, opt_out: true, task: null }))
    r = await renderApp('/', { user: user('admin') })
    expect(screen.queryByTestId('ai-panel-diagnose-appliance')).toBeNull()
    r.unmount()

    page()
    route('GET', '/api/ai/appliance/subjects', () => apiFail(500, 'E_INTERNAL'))
    r = await renderApp('/', { user: user('admin') })
    expect(screen.queryByTestId('dashboard-diagnoses')).toBeNull()
    r.unmount()

    page()
    const before = callsTo('GET', '/api/ai/appliance/subjects').length
    await renderApp('/', { user: user('operator') })
    expect(callsTo('GET', '/api/ai/appliance/subjects')).toHaveLength(before)
  })

  it('tâche qui n’aboutit pas : relectures espacées après un moment ; une relecture en échec ne retire pas le cadre', async () => {
    vi.useFakeTimers()
    let fail = false
    let status = 'running'
    route('GET', '/api/ai/output', () => (fail
      ? apiFail(500, 'E_INTERNAL')
      : { enabled: true, opt_out: false, task: { ...done().task, status, output: status === 'done' ? { texte: 'Fini.' } : null } }))
    const tick = async (ms: number) => act(async () => {
      await vi.advanceTimersByTimeAsync(ms)
    })
    // Un pas par relecture : React ne réarme la minuterie qu'à la sortie de act.
    const steps = async (n: number, ms: number) => {
      for (let i = 0; i < n; i++) await tick(ms)
    }
    const reads = () => callsTo('GET', '/api/ai/output').length
    render(
      <Providers initial={session(user('admin'))}>
        <AiTaskPanel kind="essai" subjectId="s1" title="Essai" pollMs={100}>{o => <span data-testid="sortie">{String(o.texte)}</span>}</AiTaskPanel>
      </Providers>,
    )
    await tick(10)
    expect(reads()).toBe(1)
    expect(callsTo('GET', '/api/ai/output')[0]!.url).toContain('kind=essai')
    expect(screen.getByTestId('ai-pending')).not.toBeNull()
    fail = true
    await steps(SLOW_AFTER, 100)
    expect(reads()).toBe(1 + SLOW_AFTER)
    // Les relectures ont échoué : le cadre et l'attente restent affichés.
    expect(screen.getByTestId('ai-pending')).not.toBeNull()
    await steps(9, 100)
    expect(reads()).toBe(1 + SLOW_AFTER)
    fail = false
    status = 'done'
    await steps(2, 100)
    expect(reads()).toBe(2 + SLOW_AFTER)
    expect(screen.getByTestId('sortie').textContent).toBe('Fini.')
    await tick(5000)
    expect(reads()).toBe(2 + SLOW_AFTER)
  })

  it('page de l’action proposée', () => {
    const pages = {
      'rerun-selftest': '/', 'check-update': '/updates', 'retry-update': '/updates', 'rollback-update': '/updates', 'import-update': '/updates',
      'renew-certificate': '/system/tls', 'check-dns': '/catalog/dns', 'check-admin-networks': '/system', 'check-ai-connector': '/system/ai',
      'view-scan-health': '/scans/health',
    }
    for (const [action, page] of Object.entries(pages)) expect([action, actionLink({ action })]).toEqual([action, page])
    for (const action of ['retry-install', 'update-module', 'uninstall-module']) {
      expect(actionLink({ action, module: 'trivy' })).toBe('/catalog/trivy')
      // Sans module nommé, aucune page à proposer.
      expect(actionLink({ action })).toBeNull()
    }
    expect(actionLink({ action: 'update-module', module: 'a/b?c' })).toBe('/catalog/a%2Fb%3Fc')
    expect(actionLink({ action: 'none' })).toBeNull()
    expect(actionLink({})).toBeNull()
    expect(actionLink({ action: 'inconnue' })).toBeNull()
  })
})

describe('figures et aides', () => {
  it('accord en nombre selon la langue, repli sur le texte unique', () => {
    expect(translatePlural('fr', 'dashboard.figures.severity.critical', 0)).toBe('0 critique')
    expect(translatePlural('fr', 'dashboard.figures.severity.critical', 1)).toBe('1 critique')
    expect(translatePlural('fr', 'dashboard.figures.severity.critical', 2)).toBe('2 critiques')
    expect(translatePlural('en', 'dashboard.health.more', 1)).toBe('Show the other item')
    expect(translatePlural('en', 'dashboard.figures.verdict.failed', 0)).toBe('0 rejected')
    expect(translatePlural('fr', 'dashboard.health.count', 3, { checks: 12 })).toBe('3 points à traiter sur 12 contrôles')
    // Clé sans formes : le texte unique, {count} renseigné.
    expect(translatePlural('fr', 'dashboard.figures.scansRunning', 4)).toBe('4 en cours')
    expect(translatePlural('fr', 'cle.absente', 4)).toBe('cle.absente')
  })

  it('durées, tailles et nombres dans la langue de l’utilisateur', () => {
    const now = Date.parse('2026-12-23T08:00:00Z')
    let fmt!: ReturnType<typeof useFormat>
    function Probe() {
      fmt = useFormat()
      return null
    }
    const r = render(<Providers initial={session(user('viewer'))}><Probe /></Providers>)
    expect(fmt.ago('2026-12-23T07:59:40Z', now)).toBe('maintenant')
    expect(fmt.ago('2026-12-23T07:18:00Z', now)).toBe('il y a 42 minutes')
    expect(fmt.ago('2026-12-23T03:00:00Z', now)).toBe('il y a 5 heures')
    expect(fmt.ago('2026-12-22T07:00:00Z', now)).toBe('hier')
    expect(fmt.ago('2026-12-20T07:00:00Z', now)).toBe('il y a 3 jours')
    expect(fmt.ago(null, now)).toBe('jamais')
    expect(fmt.ago('pas une date', now)).toBe('pas une date')
    expect(fmt.gb(1536)).toBe('1,5')
    expect(fmt.gb(204800)).toBe('200')
    expect(fmt.count(1234567)).toBe('1\u202f234\u202f567')
    r.unmount()
    render(<Providers locale="en" initial={session(user('viewer', { locale: 'en' }))}><Probe /></Providers>)
    expect(fmt.ago('2026-12-23T07:18:00Z', now)).toBe('42 minutes ago')
    expect(fmt.count(1234567)).toBe('1,234,567')
  })

  it('états d’une analyse, d’un service, d’un disque et du certificat', () => {
    expect(scanState({ status: 'done', verdict: 'passed' })).toMatchObject({ key: 'scans.verdicts.passed', color: 'success' })
    expect(scanState({ status: 'done', verdict: 'failed' })).toMatchObject({ key: 'scans.verdicts.failed', color: 'error' })
    expect(scanState({ status: 'done', verdict: 'inconclusive' })).toMatchObject({ key: 'scans.verdicts.inconclusive', color: 'warning' })
    for (const s of ['dispatched', 'running', 'ingesting']) expect(scanState({ status: s, verdict: null })).toMatchObject({ key: `scans.statuses.${s}`, icon: null })
    expect(scanState({ status: 'error', verdict: null })).toMatchObject({ key: 'scans.statuses.error', color: 'error' })
    expect(scanState({ status: 'cancelled', verdict: null }).key).toBe('scans.statuses.cancelled')
    expect(scanState({ status: 'queued', verdict: null }).key).toBe('scans.statuses.queued')
    expect(scanState({ status: 'done', verdict: null }).key).toBe('scans.statuses.done')

    expect(['active', 'pass', 'warn', 'activating', 'deactivating', 'failed', 'fail', 'inactive', undefined].map(statusDot))
      .toEqual(['success', 'success', 'warning', 'warning', 'warning', 'error', 'error', 'neutral', 'neutral'])
    expect(diskTone({ size_mb: 100, avail_mb: 50 })).toBe('accent')
    expect(diskTone({ size_mb: 100, avail_mb: 15 })).toBe('warning')
    expect(diskTone({ size_mb: 100, avail_mb: 5 })).toBe('error')
    expect(diskTone({ size_mb: 0, avail_mb: 0 })).toBe('accent')
    const now = Date.parse('2026-12-23T08:00:00Z')
    expect(tlsDaysLeft('2026-12-30T08:00:00Z', now)).toBe(7)
    expect(tlsDaysLeft('2026-12-22T08:00:00Z', now)).toBe(-1)
    expect(tlsDaysLeft(null, now)).toBeNull()
    expect(tlsDaysLeft('pas une date', now)).toBeNull()
  })

  it('certificat : pastille selon l’échéance', async () => {
    for (const [notAfter, expected] of [['2026-12-30T08:00:00Z', 'warning'], ['2026-12-01T08:00:00Z', 'error'], [null, 'neutral']] as const) {
      vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-12-23T08:00:00Z'))
      page({ state: state({ tls: { mode: 'imported', subject_alt_names: [], not_before: null, not_after: notAfter, fingerprint_sha256: null, ca_fingerprint_sha256: null } }) })
      const r = await renderApp('/')
      const identity = screen.getByTestId('appliance-identity')
      expect(identity.textContent).toContain('Certificat importé')
      expect(identity.querySelector('.astryx-badge')?.getAttribute('data-variant')).toBe(expected)
      expect(identity.textContent?.includes('Expire le')).toBe(expected !== 'neutral')
      r.unmount()
    }
  })

  it('anneau borné, barre sans part nulle, courbe sans série grave', () => {
    const r = render(
      <Providers initial={session(user('viewer'))}>
        <ScoreRing score={140} tone="success" label="score" />
        <SegmentBar label="vide" testId="bar-empty" segments={[{ key: 'a', value: 0, color: 'red', label: 'a' }]} />
        <SegmentBar label="parts" testId="bar" segments={[{ key: 'a', value: 3, color: 'red', label: '3 a' }, { key: 'b', value: 0, color: 'blue', label: '0 b' }, { key: 'c', value: 1, color: 'green', label: '1 c' }]} />
        <Sparkline open={[4]} severe={[0]} label="un point" pointTitle={i => `jour ${i}`} />
      </Providers>,
    )
    expect(screen.getByTestId('health-score').textContent).toBe('100')
    expect(screen.getByTestId('bar-empty').children).toHaveLength(0)
    expect([...screen.getByTestId('bar').children].map(c => c.getAttribute('title'))).toEqual(['3 a', '1 c'])
    const spark = screen.getByTestId('sparkline')
    expect(spark.querySelectorAll('[data-point]')).toHaveLength(1)
    // Sans appelant à prévenir, le survol trace quand même le repère.
    fireEvent.mouseEnter(spark.querySelector('[data-point="0"]')!)
    expect(within(spark).getByTestId('sparkline-cursor')).not.toBeNull()
    r.unmount()
  })

  it('lecture vivante : relue à intervalle et au retour sur l’onglet, jamais onglet masqué ; rien sans adresse', async () => {
    vi.useFakeTimers()
    let n = 0
    route('GET', '/api/x', () => ({ n: ++n }))
    let q!: ReturnType<typeof useLiveQuery<{ n: number }>>
    function Probe({ url }: { url: string | null }) {
      q = useLiveQuery<{ n: number }>(url, 1000)
      return null
    }
    const tick = async (ms: number) => act(async () => {
      await vi.advanceTimersByTimeAsync(ms)
    })
    const r = render(<Providers initial={session(user('viewer'))}><Probe url="/api/x" /></Providers>)
    await tick(10)
    expect(q.data).toEqual({ n: 1 })
    await tick(1000)
    expect(q.data).toEqual({ n: 2 })
    const visibility = vi.spyOn(document, 'visibilityState', 'get')
    visibility.mockReturnValue('hidden')
    await tick(3000)
    expect(q.data).toEqual({ n: 2 })
    document.dispatchEvent(new Event('visibilitychange'))
    await tick(10)
    expect(q.data).toEqual({ n: 2 })
    visibility.mockReturnValue('visible')
    document.dispatchEvent(new Event('visibilitychange'))
    await tick(10)
    expect(q.data).toEqual({ n: 3 })
    r.unmount()
    await tick(5000)
    expect(callsTo('GET', '/api/x')).toHaveLength(3)

    render(<Providers initial={session(user('viewer'))}><Probe url={null} /></Providers>)
    await tick(2000)
    await act(async () => {
      await q.reload()
    })
    expect(q.data).toBeNull()
    expect(q.loading).toBe(false)
    vi.useRealTimers()
  })
})
