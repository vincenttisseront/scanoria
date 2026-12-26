// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pages « Applications en ligne » (1.6.0, T1) : un test bloqué n'est jamais
// présenté comme bon, des résultats inconnus ne sont jamais « 0 », conseils de
// pare-feu seulement quand une protection a refusé, test lancé par un opérateur.

import { fireEvent, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { ModuleAccess, Monitoring, OnlineApplication, OnlineChanges, OnlineScan, SecondAccount, TestAccount } from '#shared/online'
import type { CveCheck } from '#shared/online-cves'
import type { OnlineRoute } from '#shared/online-routes'
import type { RoutesView } from '../../ui/src/components/online/routes'
import type { ApiView } from '../../ui/src/components/online/api'
import type { RolesView } from '../../ui/src/components/online/roles'
import type { ScriptsView } from '../../ui/src/components/online/scripts'
import type { DnsView, TlsView } from '../../ui/src/components/online/tls'
import type { VersionView } from '../../ui/src/components/online/version'
import { apiFail, callsTo, renderApp, route, screen, settle, user } from './helpers'

const ID = '6f1c2f0e-1111-4222-8333-944455556666'
const access = (over: Partial<ModuleAccess> = {}): ModuleAccess => ({
  module_id: 'nuclei', state: 'reached', reason: null, pace: 'production', rate: 25, slowdowns: 0, probes: 40, refused: 0,
  baseline_ms: 120, during_ms: 140, last_status: 200, tested: 500, planned: 500, session: null, ...over,
})
const scan = (modules: ModuleAccess[], over: Partial<OnlineScan> = {}): OnlineScan => ({
  id: 's1', number: 12, status: 'done', verdict: 'passed', mode: 'passive', queued_at: '2026-12-25T08:00:00Z', finished_at: '2026-12-25T08:10:00Z',
  access: modules[0]?.state ?? null, modules, monitored: false, targeted: false, ...over,
})
const app = (over: Partial<OnlineApplication> = {}): OnlineApplication => ({
  id: ID, name: 'Portail', url: 'https://portail.exemple.test/', kind: 'permanent', mode: 'passive', state: 'active', project_id: 'p1', project_name: 'Portail client',
  last_scan: scan([access()]), running: false, findings: { critical: 0, high: 2, medium: 1, low: 0, info: 0 }, findings_partial: false, findings_scan_id: 's1', findings_at: '2026-12-25T08:10:00Z', ...over,
})
const WEEKLY: Monitoring = { enabled: true, hour_from: 1, hour_to: 5, reason: null, next_at: '2027-01-01T00:00:00Z' }
const NO_CHANGE: OnlineChanges = { scan_id: 's1', introduced: [], gone: [], introduced_total: 0, gone_total: 0, compared: [{ module_id: 'nuclei', previous_scan_id: 's0', complete: true }], not_compared: [] }
function detail(a: OnlineApplication, monitoring: Monitoring | null = WEEKLY, changes: Partial<OnlineChanges> = {}, more: OnlineScan[] = [], account: TestAccount | null = null, facts: { routes?: RoutesView | null, tls?: TlsView | null, scripts?: ScriptsView | null, roles?: RolesView | null, api?: ApiView | null, second_account?: SecondAccount | null, dns?: DnsView | null, cves?: CveCheck[], version?: VersionView | null, version_source?: { path: string, key: string | null } | null, ready?: string[] } = {}) {
  route('GET', `/api/applications/${ID}/changes`, () => ({ ...NO_CHANGE, ...changes }))
  route('GET', `/api/applications/${ID}`, () => ({ application: a, scans: [...(a.last_scan ? [a.last_scan] : []), ...more], monitoring, account, routes: null, second_account: null, roles: null, api: null, tls: null, scripts: null, dns: null, cves: [], version: null, version_source: null, ready: [], ...facts }))
}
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
    route('POST', `/api/dast/targets/${ID}/scans`, () => fail ? apiFail(409, 'E_CONFLICT', 'target-suspended') : { scan_id: 's2', number: 13, url: '/scans/s2' })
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
    expect(document.body.textContent).toContain('Cible suspendue.')
  })

  it('test actif (1.6.19) : administrateur, cible confirmée en actif, modale et avertissement de cible permanente', async () => {
    detail(app({ mode: 'active' }))
    let reason: string | null = 'passive-no-module'
    route('POST', `/api/dast/targets/${ID}/scans`, () => reason ? apiFail(409, 'E_PRECONDITION', reason) : { scan_id: 's2', number: 13, url: '/scans/s2' })
    const r = await renderApp(`/applications/${ID}`, { user: user('admin') })
    fireEvent.click(screen.getByRole('button', { name: 'Tester maintenant' }))
    await settle()
    expect(document.body.textContent).toContain('l’agent navigateur n’agit qu’en mode actif')
    reason = null
    fireEvent.click(screen.getByTestId('test-active'))
    await settle()
    expect(screen.getByTestId('test-active-permanent').textContent).toContain('https://portail.exemple.test/')
    const dialog = screen.getByTestId('confirm-dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Tester (actif)' }))
    await settle()
    expect(callsTo('POST', `/api/dast/targets/${ID}/scans`).at(-1)?.body).toEqual({ mode: 'active' })
    expect(document.body.textContent).toContain('Test actif de Portail lancé.')
    r.unmount()
    detail(app({ mode: 'active' }))
    const o = await renderApp(`/applications/${ID}`, { user: user('operator') })
    expect(screen.queryByTestId('test-active')).toBeNull()
    o.unmount()
    detail(app())
    await renderApp(`/applications/${ID}`, { user: user('admin') })
    expect(screen.queryByTestId('test-active')).toBeNull()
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

describe('surveillance et changements (1.6.2, T2)', () => {
  const item = (id: string, title: string) => ({ id, tool: 'zap', rule_id: id, severity: 'medium', title, path: 'https://portail.exemple.test/' })

  it('écarts affichés avec leurs limites', async () => {
    detail(app(), WEEKLY, {
      introduced: [item('f1', 'En-tête absent')], introduced_total: 3, gone: [item('f2', 'Cookie sans Secure')], gone_total: 1,
      compared: [{ module_id: 'zap', previous_scan_id: 's0', complete: false }],
      not_compared: [{ module_id: 'nuclei', reason: 'not-reached' }, { module_id: 'browser-agent', reason: 'first-test' }],
    })
    await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('changes-new').textContent).toContain('En-tête absent')
    expect(screen.getByTestId('changes-new').textContent).toContain('2 autres')
    expect(screen.getByTestId('changes-gone').textContent).toContain('Cookie sans Secure')
    const text = screen.getByTestId('changes').textContent
    expect(text).toContain('en partie cachée à zap')
    expect(text).toContain('Pas de comparaison pour nuclei : ce test n’a pas atteint')
    expect(text).toContain('Pas de comparaison pour browser-agent : aucun test précédent')
    expect(text).not.toContain('Rien n’a changé')
  })

  it('rien n\'a changé, et test de surveillance marqué dans l\'historique', async () => {
    detail(app(), WEEKLY, {}, [scan([access()], { id: 's0', number: 11, monitored: true })])
    await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('changes').textContent).toContain('Rien n’a changé')
    expect(screen.getByTestId('history-s0').textContent).toContain('surveillance')
    expect(screen.getByTestId('history-s1').textContent).not.toContain('surveillance')
    expect(callsTo('GET', `/api/applications/${ID}/changes`).length).toBeGreaterThan(0)
  })

  it('un opérateur règle la surveillance ; un lecteur la lit seulement', async () => {
    detail(app())
    route('PUT', `/api/applications/${ID}/monitoring`, () => ({ monitoring: WEEKLY }))
    const r = await renderApp(`/applications/${ID}?tab=settings`, { user: user('viewer') })
    expect(screen.getByTestId('monitoring').textContent).toContain('entre 01:00 et 05:00')
    expect(screen.queryByRole('button', { name: 'Régler' })).toBeNull()
    r.unmount()
    await renderApp(`/applications/${ID}?tab=settings`, { user: user('operator') })
    fireEvent.click(screen.getByRole('button', { name: 'Régler' }))
    await settle()
    fireEvent.click(screen.getByRole('switch', { name: /Tester chaque semaine/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Enregistrer' }))
    await settle()
    expect(callsTo('PUT', `/api/applications/${ID}/monitoring`)[0]?.body).toEqual({ enabled: false, hour_from: 1, hour_to: 5 })
    expect(document.body.textContent).toContain('Surveillance enregistrée.')
  })

  it('recette : pourquoi elle n\'est pas surveillée, sans réglage proposé', async () => {
    detail(app({ kind: 'ephemeral' }), { ...WEEKLY, reason: 'ephemeral', next_at: null })
    await renderApp(`/applications/${ID}?tab=settings`, { user: user('admin') })
    expect(screen.getByTestId('monitoring').textContent).toContain('Une recette n’est pas surveillée')
    expect(screen.queryByRole('button', { name: 'Régler' })).toBeNull()
  })
})

describe('connexion de test (1.6.7, T3)', () => {
  const ACCOUNT: TestAccount = { username: 'test-portail', login_path: '/connexion', marker: 'Déconnexion', updated_at: '2026-12-25T08:00:00Z' }
  const field = (name: RegExp, value: string) => fireEvent.change(within(screen.getByTestId('account-dialog')).getByLabelText(name), { target: { value } })
  const saveButton = () => within(screen.getByTestId('account-dialog')).getByRole('button', { name: 'Enregistrer' })

  it('sans compte : dit que seul le visible est testé ; un administrateur en ajoute un', async () => {
    detail(app({ url: 'http://portail.exemple.test/' }))
    route('PUT', `/api/applications/${ID}/account`, () => ({ account: ACCOUNT }))
    const r = await renderApp(`/applications/${ID}?tab=settings`, { user: user('operator') })
    expect(screen.getByTestId('account').textContent).toContain('Seul ce qui est visible sans connexion')
    expect(screen.queryByRole('button', { name: 'Ajouter un compte' })).toBeNull()
    r.unmount()
    await renderApp(`/applications/${ID}?tab=settings`, { user: user('admin') })
    fireEvent.click(screen.getByRole('button', { name: 'Ajouter un compte' }))
    await settle()
    expect(screen.getByTestId('account-dialog').textContent).toContain('circulera en clair')
    field(/Identifiant/, 'test-portail')
    field(/Page de connexion/, '/connexion')
    field(/Repère/, 'Déconnexion')
    expect(saveButton().getAttribute('aria-disabled') ?? String(saveButton().hasAttribute('disabled'))).toBe('true')
    field(/Mot de passe/, 'motdepasse')
    fireEvent.click(saveButton())
    await settle()
    expect(callsTo('PUT', `/api/applications/${ID}/account`)[0]?.body).toEqual({ username: 'test-portail', password: 'motdepasse', login_path: '/connexion', marker: 'Déconnexion' })
    expect(document.body.textContent).toContain('Compte enregistré.')
  })

  it('modification sans ressaisir le mot de passe, puis retrait confirmé', async () => {
    detail(app(), WEEKLY, {}, [], ACCOUNT)
    route('PUT', `/api/applications/${ID}/account`, () => ({ account: ACCOUNT }))
    route('DELETE', `/api/applications/${ID}/account`, () => ({ ok: true }))
    await renderApp(`/applications/${ID}?tab=settings`, { user: user('admin') })
    fireEvent.click(within(screen.getByTestId('account')).getByRole('button', { name: 'Modifier' }))
    await settle()
    expect(screen.getByTestId('account-dialog').textContent).not.toContain('circulera en clair')
    field(/Repère/, 'Mon compte')
    fireEvent.click(saveButton())
    await settle()
    expect(callsTo('PUT', `/api/applications/${ID}/account`)[0]?.body).toEqual({ username: 'test-portail', login_path: '/connexion', marker: 'Mon compte' })
    fireEvent.click(within(screen.getByTestId('account')).getByRole('button', { name: 'Retirer' }))
    await settle()
    expect(callsTo('DELETE', `/api/applications/${ID}/account`)).toHaveLength(0)
    const confirm = screen.getAllByRole('button', { name: 'Retirer' }).find(b => b.closest('dialog, [role=alertdialog]'))
    fireEvent.click(confirm!)
    await settle()
    expect(callsTo('DELETE', `/api/applications/${ID}/account`)).toHaveLength(1)
  })

  it('connexion échouée : jamais présentée comme testée ; session tenue : combien de vérifications', async () => {
    detail(app({ last_scan: scan([access({ state: 'login-failed', reason: 'second-factor', session: { during: true, checks: 0 } })], { verdict: 'inconclusive' }), findings: null, findings_scan_id: null, findings_at: null }), WEEKLY, {}, [], { ...ACCOUNT, username: null })
    const r = await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('access-summary').textContent).toContain('L’application n’a pas été testée')
    expect(screen.getByTestId('access-nuclei').textContent).toContain('un second facteur est demandé')
    expect(screen.getByTestId('access-nuclei').textContent).not.toContain('vérifiée au début')
    expect(screen.queryByTestId('allow-advice')).toBeNull()
    fireEvent.click(screen.getAllByText('Réglages')[0]!)
    await settle()
    expect(screen.getByTestId('account').querySelector('dl')?.textContent).not.toContain('Identifiant')
    r.unmount()
    detail(app({ last_scan: scan([access({ session: { during: true, checks: 12 } }), access({ module_id: 'zap', session: { during: false, checks: 0 } })]) }))
    await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('access-nuclei').textContent).toContain('puis 12 fois pendant le test')
    expect(screen.getByTestId('access-zap').textContent).toContain('au début du test seulement')
  })
})

describe('routes du code et routes en ligne (1.6.9, T4)', () => {
  const r = (path: string, over: Partial<OnlineRoute> = {}): OnlineRoute => ({ method: 'GET', path, code: 'not-seen', online: 'open', status: 200, why: null, flag: null, under: null, ...over })
  const report = (over: Partial<RoutesView> = {}): RoutesView => ({
    code: [r('/'), r('/admin', { code: 'seen', flag: 'guard-missing-online' }), r('/compte', { code: 'seen', online: 'protected', status: 302 }),
      r('/ancienne', { online: 'absent', status: 404 }), r('/panier', { method: 'POST', online: 'skipped', status: null, why: 'method' })],
    online: [r('/debug', { code: 'none' })], online_total: 3, complete: true, declared: true, gated: false, scan_id: 's1', scan_number: 12, at: '2026-12-25T08:10:00Z', ...over,
  })
  const show = async (label: RegExp) => {
    fireEvent.click(screen.getByRole('combobox', { name: 'Afficher' }))
    await settle()
    fireEvent.click(screen.getByRole('option', { name: label }))
    await settle()
  }

  it('écarts d\'abord, puis chaque groupe avec ce qu\'il veut dire', async () => {
    detail(app(), WEEKLY, {}, [], null, { routes: report(), ready: ['online-check'] })
    await renderApp(`/applications/${ID}?tab=checks`)
    const panel = screen.getByTestId('routes')
    expect(panel.textContent).toContain('1 route à regarder')
    expect(screen.getByTestId('routes-list').textContent).toContain('GET /admin')
    expect(screen.getByTestId('routes-list').textContent).toContain('Elle répond pourtant sans connexion')
    expect(screen.getByTestId('routes-list').textContent).not.toContain('/compte')
    await show(/Non demandées \(1\)/)
    expect(screen.getByTestId('routes-list').textContent).toContain('POST /panier')
    expect(panel.textContent).toContain('Elles ne sont ni saines ni en défaut')
    await show(/Inconnues du code \(1\)/)
    expect(screen.getByTestId('routes-list').textContent).toContain('GET /debug')
    expect(panel.textContent).toContain('2 autres adresses ne sont pas affichées')
    fireEvent.change(screen.getByRole('textbox', { name: 'Chercher une adresse' }), { target: { value: 'rien' } })
    await settle()
    expect(screen.queryByTestId('routes-list')).toBeNull()
  })

  it('relevé incomplet ou sans routes du code : dit, jamais présenté comme bon', async () => {
    detail(app(), WEEKLY, {}, [], null, { routes: report({ code: [], online: [], online_total: 0, complete: false, declared: false, gated: true }), ready: [] })
    await renderApp(`/applications/${ID}?tab=checks`)
    const text = screen.getByTestId('routes').textContent
    expect(text).toContain('Rien n’a été comparé')
    expect(text).not.toContain('Aucun écart')
    expect(text).toContain('déjà franchi cette étape')
    expect(text).toContain('Relevé incomplet')
    expect(text).toContain('n’est plus actif')
  })

  it('module absent : quoi installer ; module présent : au prochain test', async () => {
    detail(app())
    const v = await renderApp(`/applications/${ID}?tab=checks`)
    expect(screen.getByTestId('routes').textContent).toContain('Installez le module')
    expect(screen.getByTestId('routes').querySelector('a')!.getAttribute('href')).toBe('/catalog')
    v.unmount()
    detail(app(), WEEKLY, {}, [], null, { ready: ['online-check'] })
    await renderApp(`/applications/${ID}?tab=checks`)
    expect(screen.getByTestId('routes').textContent).toContain('Pas encore de relevé')
  })
})

describe('connexion sécurisée et nom de domaine (1.6.11, T8)', () => {
  const day = (n: number) => new Date(Date.now() + n * 86_400_000 + 3_600_000).toISOString()
  const cert = (over: object = {}) => ({
    subject: 'portail.exemple.test', issuer: 'AC exemple', names: ['portail.exemple.test'], names_total: 3, not_before: day(-60), expires_at: day(12), expires_for: 'portail.exemple.test',
    key: 'EC', bits: 256, signature: 'sha256', self_signed: false, trusted: true, name_ok: true, chain: [], ...over,
  })
  const tls = (over: object = {}): TlsView => ({
    https: true, scan_id: 's1', scan_number: 12, at: '2026-12-25T08:10:00Z', weak_ciphers: ['TLS_RSA_WITH_RC4_128_SHA'],
    protocols: [{ name: 'TLS 1.0', accepted: true }, { name: 'TLS 1.1', accepted: null }, { name: 'TLS 1.3', accepted: true }],
    flaws: [{ id: 'heartbleed', found: false }, { id: 'robot', found: null }], certificate: cert(), ...over,
  } as TlsView)
  const dns = (over: object = {}): DnsView => ({
    literal: false, at: '2026-12-25T08:09:00Z', host: 'portail.exemple.test', cname: [], ipv4: ['192.0.2.10'], ipv6: [], pinned: ['192.0.2.10'], caa: { at: 'exemple.test', issuers: [{ tag: 'issue', value: 'ac.exemple.test' }] }, ...over,
  } as DnsView)
  const open = async (facts: object) => {
    detail(app(), WEEKLY, {}, [], null, facts)
    return renderApp(`/applications/${ID}?tab=checks`)
  }

  it('échéance en jours ; contrôle non abouti ou jamais fait : « Non vérifié »', async () => {
    await open({ tls: tls(), ready: ['sslyze'] })
    const text = screen.getByTestId('tls').textContent
    expect(screen.getByTestId('certificate-expiry').textContent).toContain('expire dans 12 jours')
    expect(text).toContain('et 2 autres')
    expect(text).toContain('TLS_RSA_WITH_RC4_128_SHA')
    expect(text).toContain('AcceptéeTLS 1.0')
    expect(text).toContain('Non vérifiéTLS 1.1')
    expect(text).toContain('AbsenteHeartbleed')
    expect(text).toContain('Non vérifiéROBOT')
    expect(text).toContain('Non vérifiéRenégociation')
    expect(screen.getByTestId('dns').textContent).toContain('Pas encore de lecture')
  })

  it('expiré, pas encore valable, autosigné, intermédiaire, illisible', async () => {
    for (const [c, wanted] of [
      [cert({ expires_at: day(-2), self_signed: true }), ['a expiré', 'autosigné']],
      [cert({ not_before: day(2), trusted: false }), ['pas encore valable', 'autorité privée']],
      [cert({ expires_at: day(0), expires_for: 'AC intermédiaire' }), ['moins d’un jour', 'intermédiaire « AC intermédiaire »']],
      [null, ['Rien n’en est conclu']],
    ] as const) {
      const v = await open({ tls: tls({ certificate: c }), ready: ['sslyze'] })
      for (const w of wanted) expect(screen.getByTestId('tls').textContent).toContain(w)
      v.unmount()
    }
  })

  it('http, module absent, module retiré', async () => {
    let v = await open({ tls: { https: false, scan_id: 's1', scan_number: 12, at: '2026-12-25T08:10:00Z' } })
    expect(screen.getByTestId('tls').textContent).toContain('Pas de connexion sécurisée')
    expect(screen.getByTestId('tls').textContent).toContain('les alertes d’échéance suivront ce dernier relevé')
    v.unmount()
    v = await open({})
    expect(screen.getByTestId('tls').textContent).toContain('Installez le module « SSLyze »')
    v.unmount()
    await open({ ready: ['sslyze'] })
    expect(screen.getByTestId('tls').textContent).toContain('Pas encore de relevé')
  })

  it('DNS : rien à signaler, écarts, lecture partielle, adresse IP', async () => {
    let v = await open({ dns: dns() })
    expect(screen.getByTestId('dns').textContent).toContain('Rien à signaler')
    expect(screen.getByTestId('dns').textContent).toContain('ac.exemple.test (règle de exemple.test)')
    v.unmount()
    v = await open({ dns: dns({ ipv4: ['192.0.2.99'], ipv6: ['2001:db8::5'], caa: { at: null, issuers: [] } }) })
    for (const w of ['Adresse changée', 'IPv6 non testée', 'Aucune règle CAA']) expect(screen.getByTestId('dns').textContent).toContain(w)
    v.unmount()
    v = await open({ dns: dns({ cname: ['ferme.exemple.test'], ipv4: [], caa: null }) })
    expect(screen.getByTestId('dns').textContent).toContain('Alias sans adresse')
    expect(screen.getByTestId('dns').textContent).toContain('n’a pas répondu à toutes les questions')
    v.unmount()
    v = await open({ dns: dns({ cname: null, ipv4: null, ipv6: null, caa: null }) })
    expect(screen.getByTestId('dns').textContent).not.toContain('Rien à signaler')
    v.unmount()
    await open({ dns: { literal: true, at: '2026-12-25T08:09:00Z' } })
    expect(screen.getByTestId('dns').textContent).toContain('adresse IP')
  })

  it('onglets : un clic change de partie, l\'adresse la garde', async () => {
    detail(app())
    await renderApp(`/applications/${ID}`)
    expect(screen.queryByTestId('tls')).toBeNull()
    fireEvent.click(screen.getAllByText('Contrôles')[0]!)
    await settle()
    expect(screen.getByTestId('tls')).toBeTruthy()
    expect(screen.queryByTestId('history')).toBeNull()
  })
})

describe('scripts envoyés aux utilisateurs (1.6.13, T7)', () => {
  const lib = (name: string, over: object = {}) => ({ name, version: '1.0.0', by: 'content', third_party: false, urls: [`/js/${name}.js`], fixed_in: null, vulns_total: 0, vulns: [], ...over })
  const report = (over: object = {}): ScriptsView => ({
    pages: 4, complete: true, libraries: [], libraries_total: 0, scripts: [], scripts_total: 0, states: { unread: 0, partial: 0, unknown: 0, recognised: 0 },
    third_parties: [], third_total: 0, scan_id: 's1', scan_number: 12, at: '2026-12-25T08:10:00Z', ...over,
  } as ScriptsView)
  const open = async (scripts: ScriptsView | null, ready = ['web-scripts']) => {
    detail(app(), WEEKLY, {}, [], null, { scripts, ready })
    return renderApp(`/applications/${ID}?tab=checks`)
  }

  it('vulnérables d\'abord, détail et version corrigée à la demande ; scripts tiers', async () => {
    await open(report({
      libraries: [
        lib('jquery', { version: '1.12.4', fixed_in: '3.5.0', vulns_total: 3, vulns: [{ ids: ['CVE-2020-11023'], severity: 'high', summary: 'XSS' }, { ids: [], severity: 'low', summary: 'autre' }] }),
        lib('bootstrap', { by: 'url', third_party: true, urls: ['https://cdn.exemple.test/bootstrap/3.3.7/bootstrap.js'], vulns_total: 1, vulns: [{ ids: [], severity: 'medium', summary: 'x' }] }),
        lib('vue'),
      ],
      third_parties: [{ host: 'cdn.exemple.test', scripts: 2, without_integrity: 1 }], third_total: 1,
    }))
    const panel = screen.getByTestId('scripts')
    expect(panel.textContent).toContain('2 bibliothèques vulnérables en ligne')
    expect(panel.textContent).toContain('à partir de la version 3.5.0')
    expect(panel.textContent).toContain('changer de version majeure')
    expect(panel.textContent).toContain('dans l’adresse seulement : https://cdn.exemple.test')
    expect(panel.textContent).not.toContain('vue 1.0.0')
    fireEvent.click(screen.getByRole('button', { name: 'Voir les 3 failles' }))
    fireEvent.click(screen.getByRole('button', { name: 'Voir 1 bibliothèque sans faille connue' }))
    await settle()
    expect(panel.textContent).toContain('CVE-2020-11023 : XSS')
    expect(panel.textContent).toContain('1 autre faille n’est pas affichée')
    expect(panel.textContent).toContain('vue 1.0.0')
    expect(screen.getByTestId('third-parties').textContent).toContain('cdn.exemple.test2 scripts1 sans « integrity »')
  })

  it('non lu, non reconnu, incomplet : dit ; module absent ou retiré', async () => {
    let v = await open(report({ complete: false, scripts_total: 6, states: { unread: 1, partial: 0, unknown: 2, recognised: 0 } }), [])
    const text = screen.getByTestId('scripts').textContent
    for (const w of ['2 scripts lus ne contiennent aucune bibliothèque reconnue', '4 scripts n’ont pas pu être lus', 'Relevé incomplet', 'n’est plus actif', 'Aucun dans les pages visitées']) expect(text).toContain(w)
    v.unmount()
    v = await open(null, [])
    expect(screen.getByTestId('scripts').textContent).toContain('Installez le module')
    v.unmount()
    await open(null)
    expect(screen.getByTestId('scripts').textContent).toContain('Pas encore de relevé')
  })
})

describe('sessions et droits par rôle (1.6.15, T6)', () => {
  const FIRST: TestAccount = { username: 'test-gestion', login_path: '/connexion', marker: 'Déconnexion', updated_at: '2026-12-25T08:00:00Z' }
  const SECOND: SecondAccount = { ...FIRST, username: 'test-lecture', rights: 'lower' }
  const page = (path: string, state: string, over: object = {}) => ({ path, of: 'first', state, status: 200, own: 20, found: 19, ...over })
  const report = (over: object = {}): RolesView => ({
    rights: 'lower', second: true, complete: true, pages: { first: 12, second: 8 }, compared: 0, shared: 6, held: true, items: [], items_total: 0,
    session: { kind: 'cookie', checked: true, days: 45, cookies: [{ name: 'sid', secure: true, http_only: false, same_site: 'Lax', days: 45 }] },
    signed_out: 'not-tested', scan_id: 's1', scan_number: 12, at: '2026-12-25T08:10:00Z', ...over,
  } as RolesView)
  const open = (roles: RolesView | null, first: TestAccount | null = FIRST, second: SecondAccount | null = SECOND, ready = ['roles-check']) => {
    detail(app(), WEEKLY, {}, [], first, { roles, second_account: second, ready })
    return renderApp(`/applications/${ID}?tab=checks`)
  }

  it('page rendue à l\'autre compte d\'abord, refus à la demande, session décrite', async () => {
    await open(report({ compared: 3, items: [page('/admin/utilisateurs', 'open'), page('/admin/journal', 'closed', { status: 403 }), page('/prefs', 'different')], items_total: 3 }))
    const panel = screen.getByTestId('roles')
    expect(panel.textContent).toContain('1 page d’un compte est rendue à l’autre')
    expect(panel.textContent).toContain('19 des 20 mots propres')
    expect(panel.textContent).not.toContain('/admin/journal')
    fireEvent.click(screen.getByRole('button', { name: 'Voir les 2 autres pages' }))
    await settle()
    expect(screen.getByTestId('role-closed').textContent).toContain('/admin/journal')
    const session = screen.getByTestId('role-session').textContent
    for (const w of ['HTTPS seulement', 'Lisible par les scripts', '45 jours', 'Longue', 'Déconnexion non testée']) expect(session).toContain(w)
  })

  it('rien de comparé, session perdue ou non vérifiable : dit, jamais « protégé »', async () => {
    await open(report({ held: false, complete: false, session: { kind: 'cookie', checked: false, days: null, cookies: [] }, signed_out: 'unknown' }))
    const text = screen.getByTestId('roles').textContent
    for (const w of ['Aucune page n’a pu être comparée', 'ses refus ne prouvent rien', 'Relevé incomplet', 'Non vérifiée', 'Déconnexion non vérifiée']) expect(text).toContain(w)
  })

  it('comptes ou module absents : ce qu\'il manque est dit', async () => {
    let v = await open(null, null, null, [])
    expect(screen.getByTestId('roles').textContent).toContain('Sans compte de test')
    expect(screen.getByTestId('roles').textContent).toContain('Installez le module')
    v.unmount()
    v = await open(report({ second: false, rights: null }), FIRST, null)
    expect(screen.getByTestId('roles').textContent).toContain('Les droits demandent un second compte')
    expect(screen.getByTestId('roles').textContent).not.toContain('Droits entre les deux comptes')
    v.unmount()
  })

  it('second compte réglé par un administrateur ; le premier refusé comme second', async () => {
    detail(app(), WEEKLY, {}, [], FIRST, {})
    route('PUT', `/api/applications/${ID}/second-account`, () => ({ account: SECOND }))
    await renderApp(`/applications/${ID}?tab=settings`, { user: user('admin') })
    const panel = screen.getByTestId('second-account')
    expect(panel.textContent).toContain('Aucun second compte')
    fireEvent.click(within(panel).getByRole('button', { name: 'Ajouter un compte' }))
    await settle()
    const dialog = within(screen.getByTestId('second-account-dialog'))
    fireEvent.change(dialog.getByLabelText(/Identifiant/), { target: { value: 'test-gestion' } })
    fireEvent.change(dialog.getByLabelText(/Mot de passe/), { target: { value: 'motdepasse' } })
    fireEvent.change(dialog.getByLabelText(/Repère/), { target: { value: 'Déconnexion' } })
    await settle()
    expect(screen.getByTestId('second-account-dialog').textContent).toContain('Ce compte est déjà le premier')
    fireEvent.change(dialog.getByLabelText(/Identifiant/), { target: { value: 'test-lecture' } })
    await settle()
    fireEvent.click(dialog.getByRole('button', { name: 'Enregistrer' }))
    await settle()
    expect(callsTo('PUT', `/api/applications/${ID}/second-account`)[0]?.body).toEqual({ username: 'test-lecture', password: 'motdepasse', login_path: '/connexion', marker: 'Déconnexion', rights: 'lower' })
  })
})

describe('tests d\'API (1.6.16, T5)', () => {
  const op = (path: string, state = 'tested', failures: string[] = [], method = 'GET') => ({ method, path, state, failures })
  const NONE = { tested: 0, auth: 0, refused: 0, unanswered: 0, ready: 0, unreadable: 0, action: 0, write: 0 }
  const report = (over: object = {}): ApiView => ({
    source: { kind: 'online', path: '/openapi.json' }, served: true, mode: 'read-only', complete: true, total: 0, states: NONE, items: [], graphql: null,
    scan_id: 's1', scan_number: 12, at: '2026-12-25T08:10:00Z', ...over,
  } as ApiView)
  const open = async (api: ApiView | null, ready = ['schemathesis']) => {
    detail(app(), WEEKLY, {}, [], null, { api, ready })
    const v = await renderApp(`/applications/${ID}?tab=checks`)
    return { v, text: () => screen.getByTestId('api').textContent }
  }

  it('défauts d\'abord, le reste à la demande, ce qui est écarté compté', async () => {
    const { text } = await open(report({
      total: 5, states: { ...NONE, tested: 2, auth: 1, write: 2 },
      items: [op('/comptes', 'tested', ['auth-not-enforced']), op('/etat'), op('/prive', 'auth'), op('/comptes', 'write', [], 'POST'), op('/comptes/{id}', 'write', [], 'DELETE')],
    }))
    for (const w of ['2 opérations testées sur 5', '1 opération a un défaut', 'rend des données sans connexion', '1 opération demande une connexion', '2 opérations qui écrivent sont écartées', 'Lecture seule']) expect(text()).toContain(w)
    expect(text()).not.toContain('/prive')
    fireEvent.click(screen.getByRole('button', { name: 'Voir les 4 autres opérations' }))
    await settle()
    expect(text()).toContain('DELETE /comptes/{id}')
  })

  it('rien de testé : dit, jamais « aucun défaut »', async () => {
    for (const [over, said] of [
      [{ source: null, served: null }, 'n’ont pas été testées'],
      [{ served: false, total: 1, states: { ...NONE, ready: 1 }, items: [op('/x', 'ready')] }, 'rien n’a été testé'],
      [{ total: 1, states: { ...NONE, refused: 1 }, items: [op('/x', 'refused')] }, '« introuvable »'],
    ] as const) {
      const { v, text } = await open(report(over))
      expect(text()).toContain(said)
      expect(text()).not.toContain('Aucun défaut')
      v.unmount()
    }
  })

  it('GraphQL et module absent', async () => {
    const { v, text } = await open(report({ graphql: { path: '/graphql', introspection: true, tested: false } }))
    expect(text()).toContain('Schéma lisible par tous')
    expect(text()).toContain('testées que sur une recette')
    v.unmount()
    expect((await open(null, [])).text()).toContain('Installez le module')
  })
})

describe('failles exploitées vérifiées en ligne (1.6.17, T10)', () => {
  const check = (cve: string, state: CveCheck['state'], over: Partial<CveCheck> = {}): CveCheck => ({
    cve, state, reasons: ['exploited'], created_at: '2026-12-25T07:00:00Z', component: 'lodash 4.17.0', open: true, hold: null, templates: [cve],
    scan: ['waiting', 'running'].includes(state) ? null : { id: 's9', number: 14, at: '2026-12-25T08:00:00Z' }, ...over,
  })

  it('faille visible : dite dès l\'ouverture, en tête du détail', async () => {
    detail(app(), WEEKLY, {}, [scan([access()], { id: 's9', number: 14, targeted: true })], null, {
      ready: ['nuclei'], cves: [check('CVE-2026-1001', 'no-match'), check('CVE-2026-1002', 'found', { reasons: ['exploited', 'weaponized'] })] })
    await renderApp(`/applications/${ID}`)
    expect(screen.getByTestId('exploited').textContent).toContain('1 faille exploitée est visible en ligne.')
    expect(screen.getByTestId('exploited').textContent).toContain('CVE-2026-1002')
    expect(screen.getByTestId('history-s9').textContent).toContain('faille exploitée')
    fireEvent.click(screen.getByRole('button', { name: 'Voir le détail' }))
    await settle()
    const rows = within(screen.getByTestId('cves')).getAllByRole('listitem')
    expect(rows[0]!.textContent).toContain('CVE-2026-1002')
    expect(rows[0]!.textContent).toContain('exploit outillé')
    expect(rows[0]!.textContent).toContain('lodash 4.17.0')
    expect(rows[0]!.textContent).toContain('Test n° 14')
  })

  it('rien vu, caché, trop risqué, sans test : jamais présenté comme corrigé', async () => {
    detail(app(), WEEKLY, {}, [], null, { ready: ['nuclei'], cves: [
      check('CVE-2026-1001', 'no-match'), check('CVE-2026-1002', 'hidden'), check('CVE-2026-1003', 'unsafe'), check('CVE-2026-1004', 'no-template'),
      check('CVE-2026-1005', 'waiting', { hold: 'monitoring-off' }), check('CVE-2026-1006', 'not-tested', { open: false, component: null }), check('CVE-2026-1007', 'waiting')] })
    await renderApp(`/applications/${ID}?tab=checks`)
    expect(screen.queryByTestId('exploited')).toBeNull()
    expect(screen.getByTestId('cves').textContent).toContain('Cela ne prouve pas que l’application est corrigée')
    const row = (cve: string) => screen.getByTestId(`cve-${cve}`).textContent
    expect(row('CVE-2026-1002')).toContain('En partie caché')
    expect(row('CVE-2026-1003')).toContain('il n’est jamais lancé en lecture seule')
    expect(row('CVE-2026-1004')).toContain('Aucun test connu')
    expect(row('CVE-2026-1005')).toContain('La surveillance de cette application est coupée')
    expect(row('CVE-2026-1006')).toContain('peut encore tourner sur l’ancienne version')
    expect(row('CVE-2026-1007')).toContain('part dans la minute')
    expect(screen.queryByRole('button', { name: 'Vérifier maintenant' })).toBeNull()
  })

  it('un opérateur lance la vérification ; refus expliqué ; module absent', async () => {
    let reason: string | null = 'no-exploited-cve'
    route('POST', `/api/applications/${ID}/cve-checks`, () => reason ? apiFail(409, 'E_PRECONDITION', reason) : { scan_id: 's3', number: 15, count: 2 })
    detail(app(), WEEKLY, {}, [], null, { ready: ['nuclei'], cves: Array.from({ length: 12 }, (_, i) => check(`CVE-2026-20${10 + i}`, 'no-match')) })
    const r = await renderApp(`/applications/${ID}?tab=checks`, { user: user('operator') })
    fireEvent.click(screen.getByRole('button', { name: 'Vérifier maintenant' }))
    await settle()
    expect(document.body.textContent).toContain('il n’y a rien à vérifier')
    reason = null
    fireEvent.click(screen.getByRole('button', { name: 'Vérifier maintenant' }))
    await settle()
    expect(document.body.textContent).toContain('Vérification de 2 failles lancée.')
    expect(within(screen.getByTestId('cves')).getAllByRole('listitem')).toHaveLength(10)
    fireEvent.click(screen.getByRole('button', { name: 'Voir les 2 autres failles' }))
    expect(within(screen.getByTestId('cves')).getAllByRole('listitem')).toHaveLength(12)
    r.unmount()
    detail(app())
    await renderApp(`/applications/${ID}?tab=checks`, { user: user('operator') })
    expect(screen.getByTestId('cves').textContent).toContain('Installez le module Nuclei')
    expect(screen.queryByRole('button', { name: 'Vérifier maintenant' })).toBeNull()
  })
})

describe('version en ligne et version validée (1.6.18, T9)', () => {
  const V2 = { tag: 'v2.0.0', commit: 'a'.repeat(40), status: 'accepted' as const, scan_id: 'r2', at: '2026-12-20T08:00:00Z' }
  const version = (over: Partial<VersionView> = {}): VersionView => ({
    state: 'validated', reason: null, release: V2, latest: V2, behind: 0, by: 'announced', commit_differs: false, compared: 3, changed: [], complete: true,
    announced: { kind: 'version', value: '2.0.0', from: 'address', where: '/version.json' }, scan_id: 's1', scan_number: 12, at: '2026-12-25T08:00:00Z', ...over,
  })
  const show = async (v: VersionView | null, over: Parameters<typeof detail>[5] = {}, tab = 'checks') => {
    detail(app(), WEEKLY, {}, [], null, { ready: ['online-check'], version: v, ...over })
    await renderApp(`/applications/${ID}?tab=${tab}`, { user: user('operator') })
  }
  const panel = () => screen.getByTestId('version').textContent

  it('validée : la preuve est dite, sans alerte', async () => {
    await show(version())
    expect(panel()).toContain('Dernière version validée')
    expect(panel()).toContain('L’adresse /version.json annonce « 2.0.0 ».')
    expect(panel()).toContain('3 fichiers publics sur 3 sont identiques à ceux de v2.0.0.')
    expect(screen.queryByTestId('version-banner')).toBeNull()
    expect(within(screen.getByTestId('version')).getAllByRole('link', { name: 'v2.0.0' })[0]!.getAttribute('href')).toBe('/releases/r2')
  })

  it('modifiée : alerte dès l\'ouverture, puis les fichiers', async () => {
    await show(version({ state: 'modified', commit_differs: true, compared: 14, changed: Array.from({ length: 12 }, (_, i) => `/js/f${i}.js`) }), {}, 'summary')
    expect(screen.getByTestId('version-banner').textContent).toContain('Version modifiée')
    fireEvent.click(screen.getByRole('button', { name: 'Voir la version' }))
    await settle()
    expect(panel()).toContain('Le commit annoncé n’est pas celui du tag')
    expect(within(screen.getByTestId('version-changed')).getAllByRole('listitem')).toHaveLength(10)
    fireEvent.click(screen.getByRole('button', { name: 'Voir les 2 autres fichiers' }))
    expect(within(screen.getByTestId('version-changed')).getAllByRole('listitem')).toHaveLength(12)
  })

  it('plus ancienne ou refusée : ce qui est en ligne et ce qui est validé', async () => {
    await show(version({ state: 'older', behind: 2, release: { ...V2, tag: 'v1.8.0', scan_id: null, at: null } }))
    expect(panel()).toContain('v1.8.0, acceptée')
    expect(panel()).toContain('2 releases validées')
  })

  it('refusée : alerte ; aucune version validée : dit', async () => {
    await show(version({ state: 'refused', release: { ...V2, status: 'refused' }, latest: null }))
    expect(screen.getByTestId('version-banner').textContent).toContain('Version non validée')
    expect(panel()).toContain('v2.0.0, non acceptée')
    expect(panel()).toContain('Aucune')
  })

  it.each([
    ['no-release', 'Aucune release du projet n’est connue'], ['no-sign', 'Déclarez l’adresse'], ['no-index', 'à partir de la prochaine release'], ['unrelated', 'construits au déploiement'],
  ] as const)('inconnue (%s) : dite, jamais « validée »', async (reason, text) => {
    await show(version({ state: 'unknown', reason, release: null, by: null, announced: null, compared: 0, complete: false }))
    expect(panel()).toContain('Version inconnue')
    expect(panel()).toContain(text)
    expect(panel()).toContain('Relevé incomplet')
    expect(panel()).not.toContain('est la dernière release acceptée')
  })

  it('jamais relevée, module absent', async () => {
    await show(null)
    expect(panel()).toContain('prochain test complet')
  })
  it('module absent : quoi installer', async () => {
    await show(null, { ready: [] })
    expect(panel()).toContain('Installez le module')
  })

  it('source réglée par un opérateur ; chemin d\'un autre site refusé ; retour à la recherche automatique', async () => {
    route('PUT', `/api/applications/${ID}/version-source`, () => ({ source: null }))
    await show(null, { version_source: { path: '/api/about', key: 'build.version' } }, 'settings')
    expect(screen.getByTestId('version-source').textContent).toContain('build.version')
    fireEvent.click(screen.getByRole('button', { name: 'Modifier la source' }))
    const dialog = within(screen.getByTestId('version-source-dialog'))
    const save = () => dialog.getByRole('button', { name: 'Enregistrer' })
    fireEvent.change(dialog.getByLabelText(/^Adresse/), { target: { value: '//autre.exemple.test/v' } })
    expect(dialog.getByText('Un chemin commence par une seule barre et n’a ni espace ni paramètres.')).toBeTruthy()
    fireEvent.change(dialog.getByLabelText(/^Adresse/), { target: { value: '/api/version' } })
    fireEvent.change(dialog.getByLabelText(/^Clé JSON/), { target: { value: '' } })
    fireEvent.click(save())
    await settle()
    expect(callsTo('PUT', `/api/applications/${ID}/version-source`)[0]!.body).toEqual({ source: { path: '/api/version', key: null } })
    fireEvent.click(screen.getByRole('button', { name: 'Modifier la source' }))
    fireEvent.click(dialog.getByRole('switch'))
    fireEvent.click(save())
    await settle()
    expect(callsTo('PUT', `/api/applications/${ID}/version-source`)[1]!.body).toEqual({ source: null })
  })
})
