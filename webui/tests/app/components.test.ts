// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Composants, mise en page et garde de navigation : modale de confirmation
// (jamais confirm()), indicateur d'attente, alertes d'état, langue, menu
// selon le rôle, déconnexion, redirections de la garde.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport, mountSuspended } from '@nuxt/test-utils/runtime'
import { h } from 'vue'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, sampleState, setLocale, settle, setUser } from './helpers'
import ConfirmModal from '~/components/ConfirmModal.vue'
import RequestProgress from '~/components/RequestProgress.vue'
import StateAlert from '~/components/StateAlert.vue'
import LocaleSwitch from '~/components/LocaleSwitch.vue'
import PageShell from '~/components/PageShell.vue'
import DefaultLayout from '~/layouts/default.vue'
import AuthLayout from '~/layouts/auth.vue'
import authMiddleware from '~/middleware/auth.global'

const { navigateToMock, toastAdd } = vi.hoisted(() => ({ navigateToMock: vi.fn((to: unknown) => ({ redirectedTo: to })), toastAdd: vi.fn() }))
mockNuxtImport('navigateTo', () => navigateToMock)
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  navigateToMock.mockClear()
  toastAdd.mockReset()
  setUser(null)
})
afterEach(async () => {
  resetApi()
  clearBody()
  await setLocale('fr')
})

describe('ConfirmModal', () => {
  it('affiche titre et texte, émet confirm, et Annuler ferme la modale', async () => {
    const w = await mountSuspended(ConfirmModal, { props: { title: 'Supprimer bob ?', body: 'Définitif.', open: true, confirmLabel: 'Supprimer' } })
    await settle()
    expect(bodyText()).toContain('Supprimer bob ?')
    expect(bodyText()).toContain('Définitif.')
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull()
    await click(button('Supprimer'))
    expect(w.emitted('confirm')).toHaveLength(1)
    await click(button('Annuler'))
    expect(w.emitted('update:open')?.at(-1)).toEqual([false])
  })

  it('avec « ack », le bouton reste désactivé tant que la case n’est pas cochée', async () => {
    const w = await mountSuspended(ConfirmModal, { props: { title: 'Revenir ?', open: true, ack: 'Je comprends' } })
    await settle()
    const confirm = button('Confirmer')
    expect(confirm.disabled).toBe(true)
    await click(confirm)
    expect(w.emitted('confirm')).toBeUndefined()
    await click(document.body.querySelector('[role="checkbox"]')!)
    expect(button('Confirmer').disabled).toBe(false)
    await click(button('Confirmer'))
    expect(w.emitted('confirm')).toHaveLength(1)
  })

  it('pendant le chargement, Annuler est désactivé ; libellés en anglais', async () => {
    await setLocale('en')
    await mountSuspended(ConfirmModal, { props: { title: 'Apply?', open: true, loading: true } })
    await settle()
    expect(button('Cancel').disabled).toBe(true)
    expect(bodyText()).toContain('Confirm')
  })
})

describe('RequestProgress', () => {
  it('indicateur d’attente annoncé (role=status) seulement quand actif', async () => {
    const off = await mountSuspended(RequestProgress, { props: { active: false, label: 'x' } })
    expect(off.find('[role="status"]').exists()).toBe(false)
    const on = await mountSuspended(RequestProgress, { props: { active: true, label: 'Étape : extraction' } })
    expect(on.find('[role="status"]').text()).toBe('Étape : extraction')
    expect(on.find('.animate-spin').exists()).toBe(true)
  })
})

describe('StateAlert', () => {
  it('rien quand l’état est disponible et sans alerte', async () => {
    const w = await mountSuspended(StateAlert, { props: { data: sampleState() } })
    expect(w.text()).toBe('')
  })

  it.each([
    ['stale', 'date de plus de 3 minutes (240 s)'],
    ['invalid', 'L’état publié est illisible.'],
    ['missing', 'n’a pas encore publié son état'],
  ])('état indisponible (%s)', async (reason, text) => {
    const w = await mountSuspended(StateAlert, { props: { data: { available: false, reason: reason as 'stale', age_seconds: 240, state: null, console_version: '0.1.0' } } })
    expect(w.text()).toContain('État de l’appliance indisponible')
    expect(w.text()).toContain(text)
  })

  it('alerte permanente après l’échec d’un retour arrière', async () => {
    const data = sampleState({ update: { alert: { code: 'E_ROLLBACK_FAILED', message: 'journal', at: '2026-11-20T10:00:00Z', version: '0.2.0' } } })
    const w = await mountSuspended(StateAlert, { props: { data } })
    expect(w.text()).toContain('Échec du retour arrière d’une mise à jour')
    expect(w.text()).toContain('version 0.2.0')
    expect(w.text()).toContain('journal : journal')
  })
})

describe('LocaleSwitch et PageShell', () => {
  it('le cadre de page affiche titre, actions et contenu ; la langue change', async () => {
    const w = await mountSuspended(PageShell, {
      props: { title: 'Titre de page' },
      slots: { default: () => h('p', 'contenu'), actions: () => h('button', 'action') },
    })
    expect(w.text()).toContain('Titre de page')
    expect(w.text()).toContain('contenu')
    expect(w.text()).toContain('action')
    const sw = await mountSuspended(LocaleSwitch)
    expect(sw.text()).toContain('Français')
    const select = sw.findComponent({ name: 'USelect' })
    select.vm.$emit('update:modelValue', 'en')
    await settle()
    expect(useNuxtApp().$i18n.locale.value).toBe('en')
  })

  it('mise en page d’authentification : contenu centré', async () => {
    const w = await mountSuspended(AuthLayout, { slots: { default: () => h('form', 'connexion') } })
    expect(w.text()).toBe('connexion')
  })
})

type NavItem = { 'label': string, 'type'?: string, 'to'?: string, 'target'?: string, 'badge'?: string, 'active'?: boolean, 'value'?: string, 'children'?: NavItem[], 'popover'?: unknown, 'aria-label'?: string }
const NAV_KEY = 'scanoria.nav.open'
function navOf(w: Awaited<ReturnType<typeof mountSuspended>>) {
  const nav = w.findComponent({ name: 'UNavigationMenu' })
  const items = nav.props('items') as NavItem[]
  // Toutes les entrées, sous-catégories dépliées (le DOM ne rend que les groupes ouverts).
  const all = items.flatMap(i => [i, ...(i.children ?? [])])
  return { nav, items, all, labels: all.map(i => i.label) }
}

describe('mise en page principale', () => {
  beforeEach(() => localStorage.removeItem(NAV_KEY))

  it('menu selon le rôle : lecteur sans utilisateurs ni audit', async () => {
    setUser('viewer')
    const w = await mountSuspended(DefaultLayout, { slots: { default: () => h('main', 'page') } })
    expect(w.text()).toContain('Tableau de bord')
    expect(w.text()).toContain('À propos')
    expect(w.text()).toContain('Alice')
    const { labels } = navOf(w)
    expect(labels).not.toContain('Utilisateurs')
    expect(labels).not.toContain('Journal d’audit')
    // Sous-catégorie sans entrée visible pour ce rôle : retirée du menu.
    // « Accès » reste, avec la seule page des jetons MCP personnels (1.4.0).
    expect(labels).toContain('Accès MCP')
    expect(labels).not.toContain('Exploitation')
    expect(labels).not.toContain('Intégrations')
  })

  it('opérateur : audit ; administrateur : utilisateurs et audit', async () => {
    setUser('operator')
    const op = navOf(await mountSuspended(DefaultLayout))
    expect(op.labels).toContain('Journal d’audit')
    expect(op.labels).not.toContain('Utilisateurs')
    setUser('admin', { display_name: null })
    const w = await mountSuspended(DefaultLayout)
    const ad = navOf(w)
    expect(ad.labels).toContain('Utilisateurs')
    expect(ad.labels).toContain('Journal d’audit')
    expect(w.text()).toContain('alice')
  })

  it('menu en catégories et sous-catégories repliables, applications des modules « service » sains', async () => {
    setUser('admin')
    const svc = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
      id,
      name,
      installed: { id, type: 'service', status: 'healthy', enabled: true, route: { hostname: id, url: `https://${id}.analyse.exemple.test/` }, ...extra },
    })
    route('GET', '/api/catalog', () => ({
      modules: [
        svc('sonarqube', 'SonarQube'),
        svc('dtrack', 'Dependency-Track'),
        svc('defectdojo', 'DefectDojo', { enabled: false }),
        svc('broken', 'Cassé', { status: 'failed' }),
        svc('ailleurs', 'Ailleurs', { route: { hostname: 'ailleurs', url: 'https://exemple.test/' } }),
        svc('clair', 'En clair', { route: { hostname: 'clair', url: 'http://clair.analyse.exemple.test/' } }),
        { id: 'trivy', name: 'Trivy', installed: { id: 'trivy', type: 'scanner', status: 'healthy', enabled: true } },
      ],
    }))
    const w = await mountSuspended(DefaultLayout, { route: '/projects' })
    await settle()
    const { nav, items } = navOf(w)
    const tree = items.map(i => i.type === 'label' ? `# ${i.label}` : i.children ? { [i.label]: i.children.map(c => c.label) } : i.label)
    expect(tree).toEqual([
      'Tableau de bord',
      '# Analyse',
      'Projets',
      'Analyses',
      'Résultats',
      'Applications en ligne',
      'Veille',
      { Suivi: ['Exceptions à approuver', 'Fiabilité des règles', 'Variantes', 'Preuves croisées', 'Protections', 'Couverture du code', 'Composants', 'Rapports', 'Santé des analyses'] },
      { Politiques: ['Quality gates', 'Profils', 'Jeux de règles', 'Licences'] },
      '# Modules',
      'Catalogue',
      'Mises à jour des modules',
      { Applications: ['Dependency-Track', 'SonarQube'] },
      '# Administration',
      { Intégrations: ['Tickets', 'Notifications', 'Cibles DAST', 'Registres', 'DefectDojo', 'Émetteurs OIDC'] },
      { Plateforme: ['Système', 'Certificats TLS', 'IA', 'Hors ligne', 'Configuration', 'Mises à jour'] },
      { Accès: ['Utilisateurs', 'Identité', 'Journal d’audit', 'Accès MCP'] },
      { Exploitation: ['Sauvegardes', 'Supervision'] },
      'Glossaire',
      'À propos',
    ])
    const apps = items.find(i => i.value === 'apps')!
    expect(apps.children!.find(i => i.label === 'SonarQube')).toMatchObject({ to: 'https://sonarqube.analyse.exemple.test/', target: '_blank' })
    // Tous les groupes fermés sur le tableau de bord : le menu tient sans défiler.
    expect(nav.props('modelValue')).toEqual([])
    expect(w.findAll('[data-slot="childList"]')).toHaveLength(0)
    expect(nav.props('tooltip')).toBe(true)
    expect(w.find('nav[aria-label="Menu principal"]').exists()).toBe(true)
    // Nom accessible sur chaque entrée (menu replié : icônes seules).
    expect(items.filter(i => i.type !== 'label').every(i => i['aria-label'] === i.label)).toBe(true)
  })

  it('groupe de la page affichée ouvert d’office, ouverture mémorisée, badge reporté sur le groupe fermé', async () => {
    setUser('admin')
    route('GET', '/api/exceptions/pending-count', () => ({ count: 2 }))
    // /system/tls est servie par la console React : une autre page du groupe.
    const w = await mountSuspended(DefaultLayout, { route: '/system/offline' })
    await settle()
    const { nav } = navOf(w)
    expect(nav.props('modelValue')).toEqual(['platform'])
    expect(JSON.parse(localStorage.getItem(NAV_KEY)!)).toEqual(['platform'])
    expect(w.find('[data-slot="childList"]').text()).toContain('Certificats TLS')
    const follow = navOf(w).items.find(i => i.value === 'follow')!
    expect(follow).toMatchObject({ 'badge': '2', 'aria-label': 'Suivi (2)' })
    expect(follow.children!.find(i => i.label === 'Exceptions à approuver')!.badge).toBe('2')
    expect(follow.popover).toEqual({ mode: 'click' })
    // Groupe ouvert : le compteur n'est affiché qu'une fois, sur l'entrée.
    nav.vm.$emit('update:modelValue', ['platform', 'follow'])
    await settle()
    expect(navOf(w).items.find(i => i.value === 'follow')!.badge).toBeUndefined()
    expect(JSON.parse(localStorage.getItem(NAV_KEY)!)).toEqual(['platform', 'follow'])
    const again = navOf(await mountSuspended(DefaultLayout, { route: '/projects' }))
    expect(again.nav.props('modelValue')).toEqual(['platform', 'follow'])
    // Mémoire illisible : groupes fermés, sans erreur.
    localStorage.setItem(NAV_KEY, '{oups')
    expect(navOf(await mountSuspended(DefaultLayout, { route: '/projects' })).nav.props('modelValue')).toEqual([])
  })

  it('installation de modules en cours : avancement n/N sur l’entrée Catalogue', async () => {
    setUser('admin')
    route('GET', '/api/catalog', () => ({
      modules: [],
      operations: [{
        id: 'op1', kind: 'install', module: 'trivy', step: 'pull', started_at: '2026-11-29T10:00:00Z', finished_at: null,
        items: [{ id: 'gitleaks', state: 'ok' }, { id: 'trivy', state: 'running' }, { id: 'checkov', state: 'pending' }],
      }],
    }))
    const w = await mountSuspended(DefaultLayout)
    await settle()
    const catalog = navOf(w).all.find(i => i.label === 'Catalogue')!
    expect(catalog.badge).toBe('1/3')
    expect(catalog['aria-label']).toBe('Catalogue (1/3)')
  })

  it('entrée active selon la page, sous-pages comprises ; groupe mis en évidence s’il est fermé', async () => {
    setUser('admin')
    const active = async (path: string) => {
      localStorage.removeItem(NAV_KEY)
      const w = await mountSuspended(DefaultLayout, { route: path })
      return navOf(w).all.filter(i => i.active).map(i => i.label)
    }
    // L'accueil est servi par l'application React : son entrée n'est jamais active dans ce menu.
    expect(await active('/projects')).toEqual(['Projets'])
    expect(await active('/scans/42')).toEqual(['Analyses'])
    expect(await active('/scans/health')).toEqual(['Santé des analyses'])
    expect(await active('/system/offline')).toEqual(['Hors ligne'])
    expect(await active('/catalog/trivy')).toEqual(['Catalogue'])
    const w = await mountSuspended(DefaultLayout, { route: '/gates/3' })
    const { nav } = navOf(w)
    nav.vm.$emit('update:modelValue', [])
    await settle()
    expect(navOf(w).items.find(i => i.value === 'policies')!.active).toBe(true)
    nav.vm.$emit('update:modelValue', ['policies'])
    await settle()
    expect(navOf(w).items.find(i => i.value === 'policies')!.active).toBe(false)
  })

  it('applique la langue du compte puis enregistre un changement de langue', async () => {
    setUser('viewer', { locale: 'en' })
    route('PATCH', '/api/account', () => ({ ok: true }))
    const w = await mountSuspended(DefaultLayout)
    await settle()
    expect(useNuxtApp().$i18n.locale.value).toBe('en')
    expect(w.text()).toContain('Dashboard')
    await setLocale('fr')
    await settle()
    expect(callsTo('PATCH', '/api/account').map(c => c.body)).toEqual([{ locale: 'fr' }])
    expect(useSession().state.value.user?.locale).toBe('fr')
  })

  it('déconnexion depuis le menu : session effacée, retour à la connexion, erreur signalée', async () => {
    setUser('admin')
    route('POST', '/api/auth/logout', () => apiFail(500, 'E_INTERNAL'))
    const w = await mountIn(DefaultLayout)
    const menu = w.findComponent({ name: 'UDropdownMenu' })
    const items = menu.props('items') as { label: string, to?: string, onSelect?: () => void }[][]
    expect(items.flat().map(i => i.label)).toEqual(['Mon compte', 'Mes notifications', 'Se déconnecter'])
    expect(items[0]![1]!.to).toBe('/notifications')
    expect(items[0]![0]!.to).toBe('/account')
    items[1]![0]!.onSelect!()
    await settle()
    expect(callsTo('POST', '/api/auth/logout')).toHaveLength(1)
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ title: 'Erreur interne de la console.' }))
    expect(useSession().state.value.user).toBeNull()
    expect(navigateToMock).toHaveBeenCalledWith('/login')
  })
})

describe('garde de navigation', () => {
  const to = (path: string, meta: Record<string, unknown> = {}, fullPath = path) => ({ path, fullPath, meta }) as never
  const guard = authMiddleware as unknown as (to: never, from: never) => Promise<unknown>

  it('charge la session si besoin et renvoie vers la connexion avec « next »', async () => {
    useState('session').value = { loaded: false, user: null, csrf: null, address: null }
    route('GET', '/api/auth/session', () => ({ authenticated: false }))
    await guard(to('/updates'), to('/'))
    expect(callsTo('GET', '/api/auth/session')).toHaveLength(1)
    expect(navigateToMock).toHaveBeenLastCalledWith({ path: '/login', query: { next: '/updates' } })
  })

  it('pages publiques libres ; pages React (connexion comprise) laissées à leur propre garde', async () => {
    expect(await guard(to('/modules/unavailable', { public: true }), to('/'))).toBeUndefined()
    expect(navigateToMock).not.toHaveBeenCalled()
    // Sans session, /login ne renvoie pas vers /login?next=/login : le plugin ui-switch recharge la page.
    setUser(null)
    expect(await guard(to('/login'), to('/'))).toBeUndefined()
    expect(await guard(to('/'), to('/updates'))).toBeUndefined()
    setUser('viewer')
    expect(await guard(to('/login'), to('/'))).toBeUndefined()
    expect(navigateToMock).not.toHaveBeenCalled()
  })

  it('mot de passe à changer, puis rôle insuffisant', async () => {
    setUser('viewer', { must_change_password: true })
    await guard(to('/updates'), to('/'))
    expect(navigateToMock).toHaveBeenLastCalledWith('/account')
    navigateToMock.mockClear()
    expect(await guard(to('/account'), to('/'))).toBeUndefined()
    setUser('operator')
    await guard(to('/system/identity', { role: 'admin' }), to('/'))
    expect(navigateToMock).toHaveBeenLastCalledWith('/')
    navigateToMock.mockClear()
    expect(await guard(to('/scans', { role: 'operator' }), to('/'))).toBeUndefined()
    expect(navigateToMock).not.toHaveBeenCalled()
  })
})
