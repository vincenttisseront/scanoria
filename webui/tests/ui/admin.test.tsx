// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Pages migrées vers React en 1.2.10 : journal d'audit, gravités (G5) et
// utilisateurs locaux.

import { act, fireEvent, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { auditQuery } from '#ui/pages/Audit'
import { byModule } from '#ui/pages/Severities'
import { createBody } from '#ui/pages/Users'
import { apiFail, callsTo, renderApp, route, screen, settle, user } from './helpers'

const query = (url: string) => Object.fromEntries(new URL(url, 'http://x').searchParams)
const btn = (name: string, root: HTMLElement = document.body) => within(root).getByRole('button', { name }) as HTMLButtonElement
const disabled = (b: HTMLElement) => b.hasAttribute('disabled') || b.getAttribute('aria-disabled') === 'true'
function openDialog(testId: string): HTMLElement {
  const open = screen.getAllByTestId(testId).filter(d => d.closest('dialog')?.open)
  expect(open).toHaveLength(1)
  return open[0]!
}
const toasts = () => document.body.textContent ?? ''

afterEach(() => {
  vi.useRealTimers()
})

const AUDIT_ROWS = [
  {
    id: '42', occurred_at: '2026-11-23T08:00:00Z', actor_user_id: '1', actor_username: 'alice', actor_type: 'user',
    actor_ip: '192.0.2.10', action: 'user.create', target_type: 'user', target_id: '7', outcome: 'success',
    request_id: '0f8fad5b-d9cb-469f-a165-70867728950e', details: { username: 'bob', role: 'viewer' },
  },
  {
    id: '41', occurred_at: '2026-11-23T07:00:00Z', actor_user_id: null, actor_username: null, actor_type: 'anonymous',
    actor_ip: null, action: 'auth.login', target_type: null, target_id: null, outcome: 'failure', request_id: null, details: {},
  },
  {
    id: '40', occurred_at: '2026-11-23T06:00:00Z', actor_user_id: null, actor_username: null, actor_type: 'system',
    actor_ip: null, action: 'update.apply', target_type: 'update', target_id: null, outcome: 'denied', request_id: null, details: {},
  },
]

/** Laisse passer le délai de saisie des filtres (300 ms). */
async function afterDebounce() {
  await act(async () => {
    await new Promise(r => setTimeout(r, 350))
  })
  await settle()
}

describe('journal d’audit', () => {
  it('liste, libellés d’acteur et de résultat, panneau latéral au clic', async () => {
    route('GET', '/api/audit', () => ({ items: AUDIT_ROWS, total: 3 }))
    const { container } = await renderApp('/system/audit', { user: user('operator') })
    await afterDebounce()
    const text = container.textContent
    expect(text).toContain('3 entrée(s)')
    expect(text).toContain('anonyme')
    expect(text).toContain('système')
    expect(text).toContain('user:7')
    expect(text).toContain('refusé')
    expect(query(callsTo('GET', '/api/audit')[0]!.url)).toMatchObject({ limit: '50', offset: '0' })
    // Une seule requête au montage, même après le délai des filtres.
    expect(callsTo('GET', '/api/audit')).toHaveLength(1)
    const table = screen.getByTestId('audit-table')
    const rows = table.querySelectorAll('tbody tr')
    expect(rows).toHaveLength(3)
    // Clic sur la ligne (hors bouton) : panneau de l'entrée 41.
    fireEvent.click(rows[1]!.querySelectorAll('td')[2]!)
    await settle()
    expect(screen.getByTestId('audit-detail').textContent).toContain('Entrée n° 41')
    // Le bouton de la date ouvre aussi le panneau (accès au clavier).
    fireEvent.click(within(table).getAllByRole('button')[0]!)
    await settle()
    const panel = screen.getByTestId('audit-detail').textContent
    expect(panel).toContain('Entrée n° 42')
    expect(panel).toContain('192.0.2.10')
    expect(panel).toContain('0f8fad5b-d9cb-469f-a165-70867728950e')
    expect(panel).toContain('"username": "bob"')
  })

  it('filtres (après délai) normalisés, valeurs invalides ignorées, pagination', async () => {
    route('GET', '/api/audit', () => ({ items: AUDIT_ROWS, total: 120 }))
    await renderApp('/system/audit', { user: user('admin') })
    await afterDebounce()
    const before = callsTo('GET', '/api/audit').length
    fireEvent.change(screen.getByLabelText('Filtrer par action (préfixe)'), { target: { value: '  AUTH. ' } })
    fireEvent.change(screen.getByLabelText('Filtrer par acteur'), { target: { value: 'x y' } })
    await afterDebounce()
    const calls = callsTo('GET', '/api/audit')
    expect(calls.length).toBe(before + 1)
    const q = query(calls.at(-1)!.url)
    expect(q.action).toBe('auth.')
    expect(q.actor).toBeUndefined()
    fireEvent.click(screen.getByRole('button', { name: 'Aller à la page 2' }))
    await settle()
    expect(query(callsTo('GET', '/api/audit').at(-1)!.url).offset).toBe('50')
    fireEvent.change(screen.getByLabelText('Filtrer par acteur'), { target: { value: 'bob' } })
    await afterDebounce()
    expect(query(callsTo('GET', '/api/audit').at(-1)!.url)).toMatchObject({ offset: '0', actor: 'bob' })
  })

  it('erreur de chargement signalée ; actualisation (anglais)', async () => {
    route('GET', '/api/audit', () => apiFail(403, 'E_FORBIDDEN'))
    const { container } = await renderApp('/system/audit', { user: user('operator', { locale: 'en' }), locale: 'en' })
    await afterDebounce()
    expect(container.textContent).toContain('Your role does not allow this action.')
    const n = callsTo('GET', '/api/audit').length
    fireEvent.click(btn('Refresh'))
    await settle()
    expect(callsTo('GET', '/api/audit').length).toBe(n + 1)
  })

  it('réservé aux opérateurs : un lecteur est renvoyé au tableau de bord', async () => {
    const { assign } = await renderApp('/system/audit', { user: user('viewer') })
    expect(assign).toHaveBeenCalledWith('/')
  })

  it('paramètres de requête', () => {
    expect(auditQuery(3, { action: 'Auth.', actor: 'bob', outcome: 'denied' })).toEqual({ limit: 50, offset: 100, action: 'auth.', actor: 'bob', outcome: 'denied' })
    expect(auditQuery(1, { action: 'a b', actor: '', outcome: 'all' })).toEqual({ limit: 50, offset: 0 })
  })
})

const MAPS = [
  { module_id: 'trivy', native: 'critical', severity: 'critical', origin: 'critical', builtin: true, updated_by: null, updated_at: '2026-11-24T08:00:00Z' },
  { module_id: 'trivy', native: 'low', severity: 'medium', origin: 'low', builtin: false, updated_by: 'admin', updated_at: '2026-11-24T08:00:00Z' },
]

describe('page Gravités (G5)', () => {
  it('administrateur : valeur d’origine affichée, retour à l’origine', async () => {
    route('GET', '/api/severity-maps', () => ({ items: MAPS }))
    route('PATCH', '/api/severity-maps', () => ({ module_id: 'trivy', native: 'low', severity: 'low', builtin: true }))
    const { container } = await renderApp('/system/severities', { user: user('admin') })
    expect(container.textContent).toContain('trivy')
    expect(container.textContent).toContain('modifiée par admin')
    expect(screen.getByTestId('map-trivy:low')).not.toBeNull()
    fireEvent.click(btn('Revenir à l’origine'))
    await settle()
    expect(callsTo('PATCH', '/api/severity-maps')[0]!.body).toEqual({ module_id: 'trivy', native: 'low', severity: null })
    expect(toasts()).toContain('Gravité enregistrée. Elle s’applique dès la prochaine analyse.')
    expect(callsTo('GET', '/api/severity-maps')).toHaveLength(2)
  })

  it('lecteur : lecture seule ; table vide', async () => {
    route('GET', '/api/severity-maps', () => ({ items: [] }))
    const { container } = await renderApp('/system/severities')
    expect(container.textContent).toContain('Seul un administrateur peut modifier cette table.')
    expect(container.textContent).toContain('Aucune gravité native rencontrée')
  })

  it('erreur d’enregistrement signalée', async () => {
    route('GET', '/api/severity-maps', () => ({ items: MAPS }))
    route('PATCH', '/api/severity-maps', () => apiFail(404, 'E_NOT_FOUND'))
    await renderApp('/system/severities', { user: user('admin') })
    fireEvent.click(btn('Revenir à l’origine'))
    await settle()
    expect(toasts()).toContain('Élément introuvable.')
  })

  it('regroupement par module', () => {
    expect(byModule([...MAPS, { ...MAPS[0]!, module_id: 'grype' }] as never).map(([m, l]) => [m, l.length])).toEqual([['trivy', 2], ['grype', 1]])
  })
})

const USERS = [
  { id: '1', username: 'alice', display_name: 'Alice', email: null, role: 'admin', locale: 'fr', is_active: true, must_change_password: false, locked_until: null, last_login_at: '2026-11-23T08:00:00Z' },
  { id: '2', username: 'bob', display_name: null, email: 'bob@exemple.test', role: 'viewer', locale: 'en', is_active: false, must_change_password: true, locked_until: '2099-01-01T00:00:00Z', last_login_at: null },
]

/** Ouvre le menu d'actions d'une ligne et choisit une entrée. */
async function menuAction(username: string, label: string) {
  fireEvent.click(screen.getByRole('button', { name: `Actions : ${username}` }))
  await settle()
  fireEvent.click(within(screen.getByRole('menu', { name: `Actions : ${username}` })).getByRole('menuitem', { name: label }))
  await settle()
}

describe('utilisateurs', () => {
  it('liste avec badges (inactif, verrouillé, mot de passe à changer)', async () => {
    route('GET', '/api/users', () => ({ items: USERS }))
    const { container } = await renderApp('/system/users', { user: user('admin') })
    const text = container.textContent
    expect(text).toContain('alice')
    expect(text).toContain('Administrateur')
    expect(text).toContain('Lecteur')
    expect(text).toContain('Verrouillé jusqu’au')
    expect(text).toContain('Mot de passe à changer')
    expect(text).toContain('Non')
  })

  it('création : bouton actif seulement avec une saisie valide, puis rechargement', async () => {
    let list: Record<string, unknown>[] = [USERS[0]!]
    route('GET', '/api/users', () => ({ items: list }))
    route('POST', '/api/users', (call) => {
      list = [...list, { ...USERS[1]!, ...(call.body as Record<string, unknown>) }]
      return { id: '3' }
    })
    await renderApp('/system/users', { user: user('admin') })
    fireEvent.click(btn('Nouvel utilisateur'))
    await settle()
    const dlg = openDialog('create-dialog')
    expect(dlg.textContent).toContain('Créer un utilisateur')
    expect(disabled(btn('Créer', dlg))).toBe(true)
    fireEvent.change(within(dlg).getByLabelText(/Identifiant/), { target: { value: ' carol ' } })
    fireEvent.change(within(dlg).getByLabelText(/Mot de passe initial/), { target: { value: 'mot-de-passe-initial' } })
    expect(disabled(btn('Créer', dlg))).toBe(false)
    fireEvent.click(btn('Créer', dlg))
    await settle()
    expect(callsTo('POST', '/api/users')[0]!.body).toEqual({
      username: 'carol', display_name: null, email: null, role: 'viewer', locale: 'fr', password: 'mot-de-passe-initial',
    })
    expect(toasts()).toContain('Utilisateur créé.')
    expect(callsTo('GET', '/api/users')).toHaveLength(2)
  })

  it('création refusée : identifiant déjà pris, mot de passe effacé', async () => {
    route('GET', '/api/users', () => ({ items: USERS }))
    route('POST', '/api/users', () => apiFail(409, 'E_USERNAME_TAKEN'))
    await renderApp('/system/users', { user: user('admin') })
    fireEvent.click(btn('Nouvel utilisateur'))
    await settle()
    const dlg = openDialog('create-dialog')
    fireEvent.change(within(dlg).getByLabelText(/Identifiant/), { target: { value: 'bob' } })
    const pwd = within(dlg).getByLabelText(/Mot de passe initial/) as HTMLInputElement
    fireEvent.change(pwd, { target: { value: 'mot-de-passe-initial' } })
    fireEvent.click(btn('Créer', dlg))
    await settle()
    expect(toasts()).toContain('Cet identifiant existe déjà.')
    expect(pwd.value).toBe('')
  })

  it('menu d’actions : modifier, réinitialiser le mot de passe, supprimer (sauf soi-même)', async () => {
    route('GET', '/api/users', () => ({ items: USERS }))
    route('PATCH', '/api/users/2', () => ({ ok: true }))
    route('POST', '/api/users/2/password', () => ({ ok: true }))
    route('DELETE', '/api/users/2', () => ({ ok: true }))
    await renderApp('/system/users', { user: user('admin') })

    fireEvent.click(screen.getByRole('button', { name: 'Actions : alice' }))
    await settle()
    expect(disabled(within(screen.getByRole('menu', { name: 'Actions : alice' })).getByRole('menuitem', { name: 'Supprimer' }))).toBe(true)
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' })
    await settle()

    await menuAction('bob', 'Modifier')
    const edit = openDialog('edit-dialog')
    expect(edit.textContent).toContain('Modifier bob')
    fireEvent.click(btn('Enregistrer', edit))
    await settle()
    expect(callsTo('PATCH', '/api/users/2')[0]!.body).toEqual({ display_name: null, email: 'bob@exemple.test', role: 'viewer', locale: 'en', is_active: false, kind: 'human' })
    expect(toasts()).toContain('Utilisateur modifié.')

    await menuAction('bob', 'Réinitialiser le mot de passe')
    const reset = openDialog('reset-dialog')
    expect(reset.textContent).toContain('Nouveau mot de passe pour bob')
    expect(disabled(btn('Enregistrer', reset))).toBe(true)
    fireEvent.change(within(reset).getByLabelText(/Nouveau mot de passe/), { target: { value: 'mot-de-passe-temporaire' } })
    fireEvent.click(btn('Enregistrer', reset))
    await settle()
    expect(callsTo('POST', '/api/users/2/password')[0]!.body).toEqual({ password: 'mot-de-passe-temporaire', must_change_password: true })

    await menuAction('bob', 'Supprimer')
    const del = openDialog('confirm-dialog')
    expect(del.textContent).toContain('Supprimer bob ?')
    expect(callsTo('DELETE', '/api/users/2')).toHaveLength(0)
    fireEvent.click(btn('Supprimer', del))
    await settle()
    expect(callsTo('DELETE', '/api/users/2')).toHaveLength(1)
    expect(toasts()).toContain('Utilisateur supprimé.')
  })

  it('erreurs : liste et modification (dernier administrateur)', async () => {
    route('GET', '/api/users', () => ({ items: USERS }))
    route('PATCH', '/api/users/1', () => apiFail(409, 'E_LAST_ADMIN'))
    await renderApp('/system/users', { user: user('admin') })
    await menuAction('alice', 'Modifier')
    const edit = openDialog('edit-dialog')
    fireEvent.click(btn('Enregistrer', edit))
    await settle()
    expect(toasts()).toContain('Impossible : c’est le dernier administrateur actif.')
    expect(openDialog('edit-dialog')).toBe(edit)
  })

  it('erreurs : réinitialisation refusée (mot de passe effacé), compte inconnu, suppression de soi refusée', async () => {
    route('GET', '/api/users', () => ({ items: USERS }))
    route('POST', '/api/users/2/password', () => apiFail(400, 'E_VALIDATION'))
    route('DELETE', '/api/users/2', () => apiFail(404, 'E_NOT_FOUND'))
    await renderApp('/system/users', { user: user('admin') })
    await menuAction('bob', 'Réinitialiser le mot de passe')
    const reset = openDialog('reset-dialog')
    const pwd = within(reset).getByLabelText(/Nouveau mot de passe/) as HTMLInputElement
    fireEvent.change(pwd, { target: { value: 'mot-de-passe-temporaire' } })
    fireEvent.click(btn('Enregistrer', reset))
    await settle()
    expect(toasts()).toContain('Certaines valeurs sont invalides.')
    expect(pwd.value).toBe('')
    fireEvent.click(btn('Annuler', reset))
    await settle()
    await menuAction('bob', 'Supprimer')
    fireEvent.click(btn('Supprimer', openDialog('confirm-dialog')))
    await settle()
    expect(callsTo('DELETE', '/api/users/2')).toHaveLength(1)
    expect(toasts()).not.toContain('Utilisateur supprimé.')
  })

  it('liste en erreur ; réservé aux administrateurs', async () => {
    route('GET', '/api/users', () => apiFail(500, 'E_INTERNAL'))
    const { container, unmount } = await renderApp('/system/users', { user: user('admin') })
    expect(container.textContent).toContain('Erreur interne de la console.')
    unmount()
    const { assign } = await renderApp('/system/users', { user: user('operator') })
    expect(assign).toHaveBeenCalledWith('/')
  })

  it('corps de création', () => {
    expect(createBody({ username: ' a ', display_name: ' ', email: 'x@exemple.test ', role: 'admin', locale: 'en', password: 'p' }))
      .toEqual({ username: 'a', display_name: null, email: 'x@exemple.test', role: 'admin', locale: 'en', password: 'p' })
  })
})
