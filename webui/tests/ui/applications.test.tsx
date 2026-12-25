// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pages « Applications en ligne » (1.6.0, T1) : un test bloqué n'est jamais
// présenté comme bon, des résultats inconnus ne sont jamais « 0 », conseils de
// pare-feu seulement quand une protection a refusé, test lancé par un opérateur.

import { fireEvent } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { ModuleAccess, OnlineApplication, OnlineScan } from '#shared/online'
import { apiFail, callsTo, renderApp, route, screen, settle, user } from './helpers'

const ID = '6f1c2f0e-1111-4222-8333-944455556666'
const access = (over: Partial<ModuleAccess> = {}): ModuleAccess => ({
  module_id: 'nuclei', state: 'reached', reason: null, pace: 'production', rate: 25, slowdowns: 0, probes: 40, refused: 0,
  baseline_ms: 120, during_ms: 140, last_status: 200, tested: 500, planned: 500, ...over,
})
const scan = (modules: ModuleAccess[], over: Partial<OnlineScan> = {}): OnlineScan => ({
  id: 's1', number: 12, status: 'done', verdict: 'passed', mode: 'passive', queued_at: '2026-12-25T08:00:00Z', finished_at: '2026-12-25T08:10:00Z',
  access: modules[0]?.state ?? null, modules, ...over,
})
const app = (over: Partial<OnlineApplication> = {}): OnlineApplication => ({
  id: ID, name: 'Portail', url: 'https://portail.exemple.test/', kind: 'permanent', mode: 'passive', state: 'active', project_id: 'p1', project_name: 'Portail client',
  last_scan: scan([access()]), running: false, findings: { critical: 0, high: 2, medium: 1, low: 0, info: 0 }, findings_partial: false, findings_scan_id: 's1', findings_at: '2026-12-25T08:10:00Z', ...over,
})
const detail = (a: OnlineApplication) => route('GET', `/api/applications/${ID}`, () => ({ application: a, scans: a.last_scan ? [a.last_scan] : [] }))
const blocked = app({ last_scan: scan([access({ state: 'blocked', reason: 'challenge', refused: 3, probes: 3, tested: 0 })], { verdict: 'inconclusive' }), findings: null, findings_scan_id: null, findings_at: null })

describe('liste des applications', () => {
  it('état et résultats de chacune ; bloquée et jamais testée ne sont pas « sans résultat »', async () => {
    route('GET', '/api/applications', () => ({ items: [
      app(), { ...blocked, id: 'b', name: 'Boutique', running: true },
      app({ id: 'n', name: 'Neuve', last_scan: null, findings: null, state: 'pending' }),
      app({ id: 'x', name: 'Extranet', findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, findings_partial: true, findings_scan_id: 's0' }),
      app({ id: 'v', name: 'Vide', findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, last_scan: scan([], { access: null }) }),
    ] }))
    await renderApp('/applications', { user: user('operator') })
    const text = (id: string) => screen.getByTestId(`application-${id}`).textContent
    expect(text(ID)).toContain('Atteinte')
    expect(text(ID)).toContain('2 de gravité haute')
    expect(text('b')).toContain('Test bloqué')
    expect(text('b')).toContain('Test en cours')
    expect(text('b')).toContain('Résultats inconnus')
    expect(text('n')).toContain('Jamais testée')
    expect(text('n')).toContain('adresse en cours de vérification')
    expect(text('v')).toContain('Accès non mesuré')
    expect(text('v')).toContain('Rien à corriger')
    expect(text('x')).toContain('Rien trouvé dans la partie testée')
    expect(text('x')).toContain('le dernier qui a atteint l’application')
    expect(screen.getByRole('link', { name: 'Gérer les cibles' }).getAttribute('href')).toBe('/system/dast')
  })

  it('aucune application : proposition à l\'administrateur seulement ; lecture impossible dite', async () => {
    route('GET', '/api/applications', () => ({ items: [] }))
    const r = await renderApp('/applications', { user: user('viewer') })
    expect(r.container.textContent).toContain('Aucune application déclarée')
    expect(screen.queryByText('Déclarer une application')).toBeNull()
    r.unmount()
    route('GET', '/api/applications', () => apiFail(500, 'E_INTERNAL'))
    await renderApp('/applications', { user: user('admin') })
    expect(screen.getByTestId('error-alert').textContent).toContain('n’ont pas pu être lues')
  })
})

describe('page d\'une application', () => {
  it('atteinte : mesures du test, lien vers les résultats, aucun conseil de pare-feu', async () => {
    detail(app())
    await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('access-summary').textContent).toContain('Atteinte')
    const facts = screen.getByTestId('access-nuclei').textContent
    expect(facts).toContain('25 requêtes par seconde')
    expect(facts).toContain('120 ms avant, 140 ms pendant')
    expect(facts).toContain('500 sur 500')
    expect(screen.queryByTestId('allow-advice')).toBeNull()
    expect(screen.getByRole('link', { name: 'Voir les résultats' }).getAttribute('href')).toBe('/findings?scan_id=s1&category=dast')
    expect(screen.getByTestId('history-s1').textContent).toContain('Test n° 12')
    expect(screen.queryByRole('button', { name: 'Tester maintenant' })).toBeNull()
  })

  it('bloquée : raison, ce que cela veut dire, et comment autoriser l\'appliance', async () => {
    detail(blocked)
    await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('access-summary').textContent).toContain('L’application n’a pas été testée')
    expect(screen.getByTestId('access-nuclei').textContent).toContain('un pare-feu applicatif présente une page de blocage')
    expect(screen.getByTestId('allow-advice').textContent).toContain(`X-Scanoria-Scan: ${ID}`)
    expect(screen.getByTestId('open-findings').textContent).toContain('Résultats inconnus')
    expect(screen.queryByRole('link', { name: 'Voir les résultats' })).toBeNull()
  })

  it('opérateur : test en lecture seule lancé, erreur expliquée', async () => {
    detail(app())
    let fail = false
    route('POST', `/api/dast/targets/${ID}/scans`, () => fail ? apiFail(409, 'E_CONFLICT', 'target-inactive') : { scan_id: 's2', number: 13, url: '/scans/s2' })
    await renderApp(`/applications/${ID}`, { user: user('operator') })
    fireEvent.click(screen.getByRole('button', { name: 'Tester maintenant' }))
    await settle()
    expect(callsTo('POST', `/api/dast/targets/${ID}/scans`)[0]?.body).toEqual({ mode: 'passive' })
    expect(callsTo('GET', `/api/applications/${ID}`).length).toBeGreaterThan(1)
    expect(document.body.textContent).toContain('Test en lecture seule de Portail lancé.')
    fail = true
    fireEvent.click(screen.getByRole('button', { name: 'Tester maintenant' }))
    await settle()
    expect(callsTo('POST', `/api/dast/targets/${ID}/scans`)).toHaveLength(2)
  })

  it('jamais testée, et application introuvable', async () => {
    detail(app({ last_scan: null, findings: null, findings_scan_id: null, findings_at: null, project_id: null, project_name: null }))
    const r = await renderApp(`/applications/${ID}`, { user: user('operator') })
    expect(screen.getByTestId('access').textContent).toContain('Aucun test terminé')
    expect(r.container.textContent).toContain('aucun projet rattaché')
    r.unmount()
    await renderApp('/applications/absente')
    expect(screen.getByTestId('error-alert').textContent).toContain('n’a pas pu être lue')
  })
})
