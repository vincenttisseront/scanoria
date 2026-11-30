// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0 (chantier A) : page Système > Identité (fournisseurs LDAP et OIDC, essai,
// activation confirmée, rattachement explicite) et boutons de connexion unique
// de la page de connexion.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import IdentityPage from '~/pages/system/identity.vue'
import LoginPage from '~/pages/login.vue'

const { navigateToMock, toastAdd } = vi.hoisted(() => ({ navigateToMock: vi.fn(), toastAdd: vi.fn() }))
mockNuxtImport('navigateTo', () => navigateToMock)
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)

const assign = vi.fn()

const LDAP = {
  id: 'p-ldap', kind: 'ldap', name: 'annuaire',
  config: { url: 'ldaps://annuaire.exemple.test', bind_dn: 'cn=scanoria,dc=exemple,dc=test', user_base: 'ou=personnes,dc=exemple,dc=test', group_mode: 'memberOf', sync: true },
  group_roles: [{ group: 'cn=scanoria-admins,ou=groupes,dc=exemple,dc=test', role: 'admin' }],
  enabled: false, last_error: null, last_test_at: null, updated_at: '2026-11-30T08:00:00Z',
  secret: { present: true, hint: '…7f' }, identities: 0,
}
const OIDC = {
  id: 'p-oidc', kind: 'oidc', name: 'sso',
  config: { issuer: 'https://idp.exemple.test/realms/entreprise', client_id: 'scanoria', scopes: ['openid', 'profile'], groups_claim: 'groups' },
  group_roles: [], enabled: true, last_error: null, last_test_at: '2026-11-30T08:00:00Z', updated_at: '2026-11-30T08:00:00Z',
  secret: { present: false, hint: null }, identities: 1,
}
const IDENT = { id: 'i1', user_id: '7', username: 'dana', provider_id: 'p-oidc', provider_name: 'sso', provider_kind: 'oidc', subject: 'dana-sub', last_login_at: '2026-11-30T08:00:00Z' }

function overview(patch: Record<string, unknown> = {}) {
  return { providers: [LDAP, OIDC], identities: [IDENT], redirect_uri: 'https://analyse.exemple.test/api/auth/oidc/callback', local_admins: 1, ...patch }
}

/** Saisit une valeur dans un champ (modales téléportées dans document.body). */
async function type(el: Element | null | undefined, value: string) {
  if (!el) throw new Error('champ introuvable')
  const input = el as HTMLInputElement
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
  await settle()
}
const byPlaceholder = (p: string) => document.body.querySelector(`input[placeholder="${p}"]`)
const testid = (id: string) => document.body.querySelector(`[data-testid="${id}"]`)
const all = (id: string) => Array.from(document.body.querySelectorAll(`[data-testid="${id}"]`))

beforeEach(async () => {
  await setLocale('fr')
  navigateToMock.mockReset()
  toastAdd.mockReset()
  assign.mockReset()
  vi.spyOn(window.location, 'assign').mockImplementation(assign)
  setUser('admin')
})
afterEach(() => {
  resetApi()
  clearBody()
  vi.restoreAllMocks()
})

describe('Système > Identité', () => {
  it('réservée aux administrateurs : aucun appel pour un opérateur', async () => {
    setUser('operator')
    route('GET', '/api/system/identity', () => overview())
    await mountIn(IdentityPage)
    await settle()
    expect(bodyText()).toContain('administrateur')
    expect(callsTo('GET', '/api/system/identity')).toHaveLength(0)
  })

  it('liste les fournisseurs, l\'URI de redirection, le secours local ; jamais de secret', async () => {
    route('GET', '/api/system/identity', () => overview())
    await mountIn(IdentityPage)
    await settle()
    expect(all('identity-provider')).toHaveLength(2)
    expect(testid('identity-redirect')?.textContent).toBe('https://analyse.exemple.test/api/auth/oidc/callback')
    expect(testid('identity-fallback')?.textContent).toContain('secours) : 1')
    const text = bodyText()
    expect(text).toContain('Jamais essayé')
    expect(text).toContain('Actif')
    expect(text).toContain('secret enregistré')
    expect(text).not.toContain('…7f')
    expect(text).toContain('Aucun groupe associé à un rôle')
    expect(text).toContain('dana-sub')
    // Jamais essayé : activation impossible.
    const toggles = all('identity-toggle') as HTMLButtonElement[]
    expect(toggles[0]!.disabled).toBe(true)
    expect(toggles[1]!.textContent).toContain('Désactiver')
  })

  it('aucun fournisseur ; erreur de chargement en toast ; anglais', async () => {
    await setLocale('en')
    route('GET', '/api/system/identity', () => overview({ providers: [], identities: [], redirect_uri: null }))
    await mountIn(IdentityPage)
    await settle()
    expect(testid('identity-none')).not.toBeNull()
    expect((testid('identity-link') as HTMLButtonElement).disabled).toBe(true)
    resetApi()
    route('GET', '/api/system/identity', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(IdentityPage)
    await settle()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
  })

  it('ajoute un annuaire LDAPS : formulaire validé, correspondance des groupes envoyée', async () => {
    route('GET', '/api/system/identity', () => overview({ providers: [], identities: [] }))
    route('POST', '/api/system/identity/providers', () => ({ ...LDAP }))
    await mountIn(IdentityPage)
    await settle()
    await click(testid('identity-add')!)
    const save = () => testid('identity-save') as HTMLButtonElement
    expect(save().disabled).toBe(true)
    await type(testid('identity-name')?.querySelector('input') ?? testid('identity-name'), 'annuaire')
    await type(byPlaceholder('ldaps://annuaire.exemple.test'), `ldap${''}://annuaire.exemple.test`)
    await type(byPlaceholder('cn=scanoria,ou=services,dc=exemple,dc=test'), 'cn=scanoria,dc=exemple,dc=test')
    await type(byPlaceholder('ou=personnes,dc=exemple,dc=test'), 'ou=personnes,dc=exemple,dc=test')
    await type(document.body.querySelector('input[autocomplete="new-password"]'), 'secret-de-liaison')
    // LDAP en clair refusé dès le formulaire.
    expect(save().disabled).toBe(true)
    await type(byPlaceholder('ldaps://annuaire.exemple.test'), 'ldaps://annuaire.exemple.test')
    expect(save().disabled).toBe(false)
    await click(button('Ajouter'))
    expect(save().disabled).toBe(true)
    await type(byPlaceholder('cn=scanoria-admins,ou=groupes,dc=exemple,dc=test'), 'cn=scanoria-admins,ou=groupes,dc=exemple,dc=test')
    await click(save())
    const body = callsTo('POST', '/api/system/identity/providers')[0]!.body as Record<string, unknown>
    expect(body).toMatchObject({
      kind: 'ldap', name: 'annuaire', secret: 'secret-de-liaison',
      config: { url: 'ldaps://annuaire.exemple.test', bind_dn: 'cn=scanoria,dc=exemple,dc=test', user_base: 'ou=personnes,dc=exemple,dc=test', group_mode: 'memberOf', sync: true },
      group_roles: [{ group: 'cn=scanoria-admins,ou=groupes,dc=exemple,dc=test', role: 'viewer' }],
    })
    expect(body.config).not.toHaveProperty('user_filter')
    expect(callsTo('GET', '/api/system/identity')).toHaveLength(2)
  })

  it('modifie un OIDC : secret retiré, avertissement de nouvel essai ; erreur E_IDP lisible', async () => {
    let fail = false
    route('GET', '/api/system/identity', () => overview({ providers: [{ ...OIDC, secret: { present: true, hint: '…aa' }, group_roles: [{ group: 'scanoria-lecture', role: 'viewer' }] }] }))
    route('PATCH', '/api/system/identity/providers/p-oidc', () => fail ? apiFail(400, 'E_VALIDATION') : ({ retest: true, unlinked: 2 }))
    await mountIn(IdentityPage)
    await settle()
    await click(button('Modifier'))
    expect(bodyText()).toContain('ferme les sessions de ses comptes jusqu’au prochain essai')
    expect((byPlaceholder('https://idp.exemple.test/realms/entreprise') as HTMLInputElement).value).toBe('https://idp.exemple.test/realms/entreprise')
    const remove = Array.from(document.body.querySelectorAll('button[role="checkbox"], input[type="checkbox"]')).at(-1)!
    await click(remove)
    await click(testid('identity-save')!)
    const body = callsTo('PATCH', '/api/system/identity/providers/p-oidc')[0]!.body as Record<string, unknown>
    expect(body).toMatchObject({ secret: null, config: { issuer: 'https://idp.exemple.test/realms/entreprise', client_id: 'scanoria', scopes: ['openid', 'profile'], groups_claim: 'groups' }, group_roles: [{ group: 'scanoria-lecture', role: 'viewer' }] })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'warning', title: expect.stringContaining('2 rattachement(s) retiré(s)') }))
    fail = true
    await click(button('Modifier'))
    await click(button('Retirer ce groupe'))
    await click(testid('identity-save')!)
    expect(callsTo('PATCH', '/api/system/identity/providers/p-oidc').at(-1)!.body).toMatchObject({ group_roles: [] })
    expect(toastAdd).toHaveBeenLastCalledWith(expect.objectContaining({ color: 'error' }))
  })

  it('essai LDAP : résultat et groupes ; échec traduit ; mot de passe effacé', async () => {
    let ok = false
    route('GET', '/api/system/identity', () => overview())
    route('POST', '/api/system/identity/providers/p-ldap/test', () => ok
      ? { ok: true, username: 'alice', role: 'admin', groups: ['cn=a', 'cn=scanoria-admins'], matched_groups: ['cn=scanoria-admins'] }
      : { ok: false, code: 'E_IDP_NO_ROLE' })
    await mountIn(IdentityPage)
    await settle()
    await click(all('identity-test')[0]!)
    const run = () => testid('identity-test-run') as HTMLButtonElement
    expect(run().disabled).toBe(true)
    const inputs = Array.from(document.body.querySelectorAll('input[autocomplete="off"]'))
    await type(inputs[0], 'alice')
    await type(inputs[1], 'mot-de-passe-annuaire')
    await click(run())
    expect(testid('identity-test-result')?.textContent).toContain('Aucun de vos groupes n’est associé à un rôle')
    expect((inputs[1] as HTMLInputElement).value).toBe('')
    expect(callsTo('POST', '/api/system/identity/providers/p-ldap/test')[0]!.body).toEqual({ username: 'alice', password: 'mot-de-passe-annuaire' })
    ok = true
    await type(inputs[1], 'mot-de-passe-annuaire')
    await click(run())
    expect(testid('identity-test-result')?.textContent).toContain('Connexion réussie : alice, rôle')
    expect(testid('identity-test-result')?.textContent).toContain('cn=scanoria-admins')
  })

  it('essai OIDC : renvoi chez le fournisseur ; retour affiché puis retiré de l\'adresse', async () => {
    route('GET', '/api/system/identity', () => overview())
    route('POST', '/api/system/identity/providers/p-oidc/test', () => ({ ok: true, redirect: 'https://idp.exemple.test/auth?state=s' }))
    await mountIn(IdentityPage)
    await settle()
    await click(all('identity-test')[1]!)
    expect(bodyText()).toContain('Vous allez être renvoyé chez le fournisseur')
    await click(testid('identity-test-run')!)
    expect(assign).toHaveBeenCalledWith('https://idp.exemple.test/auth?state=s')
    clearBody()
    await mountIn(IdentityPage, { route: '/system/identity?tested=p-oidc&result=ok' })
    await settle()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success', title: expect.stringContaining('sso') }))
    await mountIn(IdentityPage, { route: '/system/identity?tested=p-oidc&result=E_IDP_TOKEN' })
    await settle()
    expect(toastAdd).toHaveBeenLastCalledWith(expect.objectContaining({ color: 'error', title: expect.stringContaining('Jeton refusé') }))
  })

  it('activation confirmée par une modale ; refus « non essayé » affiché', async () => {
    route('GET', '/api/system/identity', () => overview({ providers: [{ ...LDAP, last_test_at: '2026-11-30T08:00:00Z' }] }))
    route('POST', '/api/system/identity/providers/p-ldap/enable', () => apiFail(409, 'E_IDP_NOT_TESTED'))
    await mountIn(IdentityPage)
    await settle()
    expect(bodyText()).toContain('Essai réussi, inactif')
    await click(testid('identity-toggle')!)
    expect(bodyText()).toContain('Activer annuaire ?')
    await click(button('Confirmer'))
    expect(callsTo('POST', '/api/system/identity/providers/p-ldap/enable')[0]!.body).toEqual({ enabled: true })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
  })

  it('retrait avec accusé de lecture ; désactivation', async () => {
    route('GET', '/api/system/identity', () => overview())
    route('DELETE', '/api/system/identity/providers/p-oidc', () => ({ ok: true, deactivated: 1 }))
    route('POST', '/api/system/identity/providers/p-oidc/enable', () => ({ ...OIDC, enabled: false }))
    await mountIn(IdentityPage)
    await settle()
    await click((all('identity-toggle') as HTMLButtonElement[])[1]!)
    expect(bodyText()).toContain('Désactiver sso ?')
    await click(button('Confirmer'))
    expect(callsTo('POST', '/api/system/identity/providers/p-oidc/enable')[0]!.body).toEqual({ enabled: false })
    await click(document.body.querySelectorAll('button[aria-label="Retirer"]')[1]!)
    expect(bodyText()).toContain('1 identité(s) rattachée(s)')
    expect(button('Confirmer').disabled).toBe(true)
    const ack = Array.from(document.body.querySelectorAll('button[role="checkbox"], input[type="checkbox"]')).at(-1)!
    await click(ack)
    await click(button('Confirmer'))
    expect(callsTo('DELETE', '/api/system/identity/providers/p-oidc')).toHaveLength(1)
  })

  it('rattachement explicite (compte local converti) puis retrait', async () => {
    route('GET', '/api/system/identity', () => overview())
    route('GET', '/api/users', () => ({ items: [{ id: '3', username: 'gilles', auth_source: 'local' }, { id: '7', username: 'dana', auth_source: 'oidc' }] }))
    route('POST', '/api/system/identity/identities', () => ({ id: 'i2', converted: true }))
    route('DELETE', '/api/system/identity/identities/i1', () => ({ ok: true }))
    const w = await mountIn(IdentityPage)
    await settle()
    await click(testid('identity-link')!)
    expect(bodyText()).toContain('Rattacher une identité à un compte existant')
    // Sélection directe (les listes Nuxt UI sont des boîtes déroulantes téléportées).
    const vm = w.vm as unknown as { linkForm: { user_id: string, provider_id: string, username: string, subject: string } }
    Object.assign(vm.linkForm, { user_id: '3', provider_id: 'p-ldap' })
    await settle()
    expect(bodyText()).toContain('il devient externe, son mot de passe est effacé')
    expect(button('Rattacher').disabled).toBe(true)
    await type(document.body.querySelectorAll('[role="dialog"] input:not([type="checkbox"])')[0] ?? null, 'gilles.annuaire')
    vm.linkForm.username = 'gilles.annuaire'
    await settle()
    await click(button('Rattacher'))
    expect(callsTo('POST', '/api/system/identity/identities')[0]!.body).toEqual({ user_id: 3, provider_id: 'p-ldap', username: 'gilles.annuaire' })
    await click(button('Retirer le rattachement'))
    expect(bodyText()).toContain('Retirer le rattachement de dana ?')
    await click(button('Confirmer'))
    expect(callsTo('DELETE', '/api/system/identity/identities/i1')).toHaveLength(1)
  })

  it('copie de l\'URI de redirection', async () => {
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('refus'))
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    route('GET', '/api/system/identity', () => overview())
    await mountIn(IdentityPage)
    await settle()
    await click(button('Copier'))
    expect(writeText).toHaveBeenCalledWith('https://analyse.exemple.test/api/auth/oidc/callback')
    expect(toastAdd).toHaveBeenLastCalledWith(expect.objectContaining({ color: 'success' }))
    await click(button('Copier'))
    expect(toastAdd).toHaveBeenLastCalledWith(expect.objectContaining({ color: 'warning' }))
  })
})

describe('connexion : fournisseurs d\'identité', () => {
  const ABOUT = { version: '1.0.0', license: 'AGPL-3.0-or-later', source_url: null }

  it('un bouton par fournisseur OIDC actif, « next » transmis ; indication d\'annuaire', async () => {
    setUser(null)
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => ({ ldap: true, oidc: [{ id: 'p-oidc', name: 'sso', label: 'SSO entreprise' }] }))
    const w = await mountIn(LoginPage, { route: '/login?next=/projects' })
    await settle()
    expect(w.find('[data-testid="login-ldap-hint"]').exists()).toBe(true)
    const sso = w.findAll('[data-testid="login-sso"]')
    expect(sso).toHaveLength(1)
    expect(sso[0]!.text()).toContain('Se connecter avec SSO entreprise')
    await sso[0]!.trigger('click')
    expect(assign).toHaveBeenCalledWith('/api/auth/oidc/p-oidc/start?next=%2Fprojects')
  })

  it('sans fournisseur : aucun bouton ; « next » externe neutralisé', async () => {
    setUser(null)
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => ({ ldap: false, oidc: [] }))
    const w = await mountIn(LoginPage, { route: '/login?next=//exemple.test' })
    await settle()
    expect(w.find('[data-testid="login-ldap-hint"]').exists()).toBe(false)
    expect(w.findAll('[data-testid="login-sso"]')).toHaveLength(0)
  })

  it('retour du fournisseur : session relue puis « next » ; refus et erreur expliqués', async () => {
    setUser(null)
    let user: Record<string, unknown> | null = { id: 7, username: 'dana', display_name: null, role: 'viewer', locale: 'fr', must_change_password: false }
    route('GET', '/api/about', () => ABOUT)
    route('GET', '/api/auth/providers', () => ({ ldap: false, oidc: [{ id: 'p-oidc', name: 'sso', label: 'sso' }] }))
    route('GET', '/api/auth/session', () => ({ authenticated: !!user, csrf: user ? 'c' : null, address: null, user }))
    await mountIn(LoginPage, { route: '/login?sso=ok&next=/projects' })
    await vi.waitFor(() => expect(navigateToMock).toHaveBeenCalledWith('/projects'))
    clearBody()
    user = null
    setUser(null)
    const w = await mountIn(LoginPage, { route: '/login?sso=ok&next=/projects' })
    await settle()
    expect(w.text()).toContain('La connexion par le fournisseur d’identité a échoué')
    const denied = await mountIn(LoginPage, { route: '/login?sso=denied' })
    await settle()
    expect(denied.text()).toContain('Connexion refusée : votre compte n’a aucun rôle')
    const error = await mountIn(LoginPage, { route: '/login?sso=error' })
    await settle()
    expect(error.text()).toContain('a échoué')
  })
})
