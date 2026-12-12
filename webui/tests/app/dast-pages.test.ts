// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cibles DAST (0.10, chantier A, § 6.5) : page Système > Cibles DAST (liste,
// actions réservées aux administrateurs, analyse passive pour un opérateur,
// mode actif confirmé dans une modale avec case à cocher, retrait confirmé,
// changement de résolution à accepter, erreurs en toast) et modale de
// déclaration (attestation obligatoire, avertissement http, URL refusée).

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, buttons, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import DastPage from '~/pages/system/dast.vue'
import DastTargetModal from '~/components/DastTargetModal.vue'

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

const ID = '3c9d2e1f-7a6b-4c5d-8e9f-0a1b2c3d4e5f'
const ID2 = '4d0e3f2a-8b7c-4d6e-9f0a-1b2c3d4e5f60'
const PROJECT = '5e1f4a3b-9c8d-4e7f-8a1b-2c3d4e5f6071'
const base = {
  id: ID, name: 'recette', url: 'https://recette.exemple.test/', owner: 'Équipe', attestation: 'Autorisé.',
  attested_by: 'admin', attested_at: '2026-11-29T08:00:00Z', kind: 'permanent', expires_at: null, state: 'active',
  mode: 'passive', active_confirmed_by: null, active_confirmed_at: null, project_id: PROJECT, project_name: 'Boutique',
  llm_app: false, created_via: 'manual', addresses: ['198.51.100.20'], auth: { header: 'Cookie', hint: '…ab12' },
  request: { id: 'r1', status: 'done', code: 'OK' }, created_at: '2026-11-29T08:00:00Z', updated_at: '2026-11-29T08:00:00Z',
}
const shared = {
  ...base, id: ID2, name: 'partagee', url: 'http://partagee.exemple.test/', project_id: null, project_name: null, auth: null,
  kind: 'ephemeral', expires_at: '2026-12-15T00:00:00Z', mode: 'active', active_confirmed_by: 'admin', active_confirmed_at: '2026-11-29T09:00:00Z',
  llm_app: true, request: { id: 'r2', status: 'failed', code: 'E_DAST_RESOLUTION_CHANGED' },
}

function input(sel: string, value: string) {
  const el = document.body.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[${sel}] input, input[${sel}], [${sel}] textarea, textarea[${sel}]`)!
  el.value = value
  el.dispatchEvent(new Event('input'))
}
const errors = () => toastAdd.mock.calls.filter(([a]) => a.color === 'error')

describe('Système > Cibles DAST', () => {
  it('lecteur : liste seule, aucune action', async () => {
    setUser('viewer')
    route('GET', '/api/dast/targets', () => ({ targets: [base, shared] }))
    await mountIn(DastPage)
    await settle()
    const text = bodyText()
    expect(text).toContain('recette')
    expect(text).toContain('https://recette.exemple.test/')
    expect(text).toContain('198.51.100.20')
    expect(text).not.toContain('ab12x')
    expect(document.body.querySelectorAll('[data-dast-target]')).toHaveLength(2)
    expect(document.body.querySelector('[data-dast-add]')).toBeNull()
    expect(document.body.querySelector('[data-dast-scan]')).toBeNull()
    expect(document.body.querySelector('[data-dast-remove]')).toBeNull()
  })

  it('liste vide, erreur de chargement affichée', async () => {
    setUser('admin')
    route('GET', '/api/dast/targets', () => ({ targets: [] }))
    await mountIn(DastPage)
    await settle()
    expect(document.body.querySelector('[data-dast-none]')).not.toBeNull()
    resetApi()
    clearBody()
    route('GET', '/api/dast/targets', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(DastPage)
    await settle()
    expect(document.body.querySelector('[data-dast-none]')).not.toBeNull()
  })

  it('opérateur : analyse passive de la cible du projet, redirection vers l’analyse', async () => {
    setUser('operator')
    route('GET', '/api/dast/targets', () => ({ targets: [base] }))
    route('POST', `/api/dast/targets/${ID}/scans`, () => ({ scan_id: 's1', number: 3, url: '/scans/s1' }))
    await mountIn(DastPage)
    await settle()
    expect(document.body.querySelector('[data-dast-activate]')).toBeNull()
    await click(document.body.querySelector('[data-dast-scan]')!)
    await click(buttons('Analyser (passif)').at(-1)!)
    expect(callsTo('POST', `/api/dast/targets/${ID}/scans`)[0]?.body).toEqual({ mode: 'passive' })
    expect(navigate).toHaveBeenCalledWith('/scans/s1')
  })

  it('opérateur : cible partagée, projet choisi, refus traduit en toast', async () => {
    setUser('operator')
    route('GET', '/api/dast/targets', () => ({ targets: [{ ...shared, mode: 'passive', request: null }] }))
    route('GET', '/api/projects', () => ({ items: [{ id: PROJECT, name: 'Boutique' }] }))
    route('POST', `/api/dast/targets/${ID2}/scans`, () => apiFail(409, 'E_PRECONDITION'))
    await mountIn(DastPage)
    await settle()
    await click(document.body.querySelector('[data-dast-scan]')!)
    await settle()
    await click(buttons('Analyser (passif)').at(-1)!)
    expect(callsTo('POST', `/api/dast/targets/${ID2}/scans`)[0]?.body).toEqual({ mode: 'passive', project_id: PROJECT })
    expect(errors()).toHaveLength(1)
    expect(navigate).not.toHaveBeenCalled()
  })

  it('admin : mode actif seulement après la case cochée, puis retour au passif', async () => {
    setUser('admin')
    route('GET', '/api/dast/targets', () => ({ targets: [base, shared] }))
    route('POST', `/api/dast/targets/${ID}/active`, () => ({ target: { ...base, mode: 'active' }, request_id: 'r3' }))
    route('DELETE', `/api/dast/targets/${ID2}/active`, () => ({ target: { ...shared, mode: 'passive' }, request_id: 'r4' }))
    await mountIn(DastPage)
    await settle()
    await click(document.body.querySelector('[data-dast-activate]')!)
    expect(document.body.querySelector('[data-dast-active-modal]')).not.toBeNull()
    expect(bodyText()).toContain('Cookie')
    const confirm = button('Confirmer le mode actif')
    expect(confirm.disabled).toBe(true)
    await click(document.body.querySelector('[role="dialog"] button[role="checkbox"], [role="dialog"] input[type="checkbox"]')!)
    await click(button('Confirmer le mode actif'))
    expect(callsTo('POST', `/api/dast/targets/${ID}/active`)[0]?.body).toEqual({ confirm: true, url: base.url })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'info' }))

    await click(button('Revenir au mode passif'))
    expect(callsTo('DELETE', `/api/dast/targets/${ID2}/active`)).toHaveLength(1)
  })

  it('admin : cible éphémère utilisée comme recette (1.1.41), URL retapée et deux cases cochées', async () => {
    setUser('admin')
    const eph = { ...shared, url: 'https://recette.exemple.test/', mode: 'passive', active_confirmed_by: null, active_confirmed_at: null, request: null }
    const done = { ...eph, created_via: 'recette', mode: 'active', active_confirmed_by: 'admin' }
    let list: Record<string, unknown>[] = [base, eph]
    route('GET', '/api/dast/targets', () => ({ targets: list }))
    route('POST', `/api/dast/targets/${ID2}/recette`, () => {
      list = [base, done]
      return { target: done, request_id: 'r10' }
    })
    await mountIn(DastPage)
    await settle()
    // Une cible permanente n'a jamais le bouton.
    expect(document.body.querySelectorAll('[data-dast-recette-use]')).toHaveLength(1)
    await click(document.body.querySelector('[data-dast-recette-use]')!)
    expect(document.body.querySelector('[data-dast-recette-modal]')).not.toBeNull()
    const confirm = () => buttons('Utiliser comme recette').at(-1)!
    for (const box of document.body.querySelectorAll<HTMLElement>('[role="dialog"] button[role="checkbox"], [role="dialog"] input[type="checkbox"]')) await click(box)
    await settle()
    // Cases cochées mais adresse pas retapée : toujours bloqué.
    expect(confirm().disabled).toBe(true)
    input('data-dast-recette-url', 'https://autre.exemple.test/')
    await settle()
    expect(confirm().disabled).toBe(true)
    input('data-dast-recette-url', eph.url)
    await settle()
    expect(confirm().disabled).toBe(false)
    await click(confirm())
    expect(callsTo('POST', `/api/dast/targets/${ID2}/recette`)[0]?.body).toEqual({ url: eph.url, not_production: true, confirm: true, ttl_minutes: 240 })
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'info' }))
    await settle()
    expect(document.body.querySelector('[data-dast-recette]')).not.toBeNull()
    expect(document.body.querySelector('[data-dast-recette-use]')).toBeNull()
  })

  it('admin : analyse active d’une cible en mode actif confirmé (1.1.42)', async () => {
    setUser('admin')
    route('GET', '/api/dast/targets', () => ({ targets: [base, { ...shared, created_via: 'recette', project_id: PROJECT, project_name: 'Boutique', request: null }] }))
    route('POST', `/api/dast/targets/${ID2}/scans`, () => ({ scan_id: 's9', number: 9, url: '/scans/s9' }))
    await mountIn(DastPage)
    await settle()
    // Seule la cible en mode actif a le bouton.
    expect(document.body.querySelectorAll('[data-dast-scan-active]')).toHaveLength(1)
    await click(document.body.querySelector('[data-dast-scan-active]')!)
    expect(bodyText()).toContain('agent navigateur')
    expect(document.body.querySelector('[data-dast-scan-active-url]')?.textContent).toContain(shared.url)
    // Cible éphémère : pas d'avertissement « cible permanente ».
    expect(document.body.querySelector('[data-dast-scan-permanent-warning]')).toBeNull()
    await click(buttons('Analyser (actif)').at(-1)!)
    expect(callsTo('POST', `/api/dast/targets/${ID2}/scans`)[0]?.body).toEqual({ mode: 'active' })
    expect(navigate).toHaveBeenCalledWith('/scans/s9')
  })

  it('admin : analyse active d’une cible permanente, avertissement rouge (1.2.1)', async () => {
    setUser('admin')
    const perm = { ...shared, kind: 'permanent', expires_at: null, request: null }
    route('GET', '/api/dast/targets', () => ({ targets: [perm] }))
    await mountIn(DastPage)
    await settle()
    await click(document.body.querySelector('[data-dast-scan-active]')!)
    const warn = document.body.querySelector('[data-dast-scan-permanent-warning]')
    expect(warn?.textContent).toContain('Cible permanente')
    expect(warn?.textContent).toContain(perm.url)
  })

  it('opérateur : jamais d’analyse active', async () => {
    setUser('operator')
    route('GET', '/api/dast/targets', () => ({ targets: [shared] }))
    await mountIn(DastPage)
    await settle()
    expect(document.body.querySelector('[data-dast-scan-active]')).toBeNull()
  })

  it('admin : refus de la recette traduit en toast', async () => {
    setUser('admin')
    const eph = { ...shared, url: 'https://recette.exemple.test/', mode: 'passive', request: null }
    route('GET', '/api/dast/targets', () => ({ targets: [eph] }))
    route('POST', `/api/dast/targets/${ID2}/recette`, () => apiFail(409, 'E_PRECONDITION'))
    await mountIn(DastPage)
    await settle()
    await click(document.body.querySelector('[data-dast-recette-use]')!)
    for (const box of document.body.querySelectorAll<HTMLElement>('[role="dialog"] button[role="checkbox"], [role="dialog"] input[type="checkbox"]')) await click(box)
    input('data-dast-recette-url', eph.url)
    await settle()
    await click(buttons('Utiliser comme recette').at(-1)!)
    expect(errors()).toHaveLength(1)
    expect(document.body.querySelector('[data-dast-recette-modal]')).not.toBeNull()
  })

  it('admin : résolution changée à accepter, suspension, nouvelle résolution, retrait confirmé', async () => {
    setUser('admin')
    route('GET', '/api/dast/targets', () => ({ targets: [base, { ...shared, state: 'suspended' }] }))
    route('POST', `/api/dast/targets/${ID2}/resolve`, () => ({ target: shared, request_id: 'r5' }))
    route('POST', `/api/dast/targets/${ID}/resolve`, () => ({ target: base, request_id: 'r6' }))
    route('POST', `/api/dast/targets/${ID}/state`, () => ({ target: { ...base, state: 'suspended' }, request_id: 'r7' }))
    route('POST', `/api/dast/targets/${ID2}/state`, () => apiFail(409, 'E_PRECONDITION'))
    route('DELETE', `/api/dast/targets/${ID}`, () => ({ target: { ...base, state: 'removed' }, request_id: 'r8' }))
    await mountIn(DastPage)
    await settle()
    expect(document.body.querySelector('[data-dast-request-error]')).not.toBeNull()
    await click(button('Accepter les nouvelles adresses'))
    expect(callsTo('POST', `/api/dast/targets/${ID2}/resolve`)[0]?.body).toEqual({ accept_change: true })
    await click(button('Résoudre à nouveau'))
    expect(callsTo('POST', `/api/dast/targets/${ID}/resolve`)[0]?.body).toEqual({ accept_change: false })
    await click(document.body.querySelector('[data-dast-suspend]')!)
    expect(callsTo('POST', `/api/dast/targets/${ID}/state`)[0]?.body).toEqual({ state: 'suspended' })
    await click(button('Reprendre'))
    expect(errors()).toHaveLength(1)

    await click(document.body.querySelectorAll('[data-dast-remove]')[0]!)
    await click(buttons('Retirer').at(-1)!)
    expect(callsTo('DELETE', `/api/dast/targets/${ID}`)).toHaveLength(1)
  })
})

describe('Modale de déclaration d’une cible', () => {
  it('attestation obligatoire, http signalé, URL piégée refusée, envoi, valeur effacée', async () => {
    setUser('admin')
    route('GET', '/api/projects', () => ({ items: [{ id: PROJECT, name: 'Boutique' }] }))
    route('POST', '/api/dast/targets', () => ({ target: { ...base, name: 'nouvelle' }, request_id: 'r9' }))
    const w = await mountIn(DastTargetModal, { props: { open: true } })
    await settle()
    const submit = () => document.body.querySelector<HTMLButtonElement>('[data-dast-submit]')!
    expect(submit().disabled).toBe(true)
    input('data-dast-name', 'nouvelle')
    input('data-dast-url', 'http://nouvelle.exemple.test/')
    input('data-dast-owner', 'Équipe')
    await settle()
    expect(document.body.querySelector('[data-dast-insecure]')).not.toBeNull()
    expect(submit().disabled).toBe(true)
    input('data-dast-attestation', 'Autorisé par le propriétaire.')
    await settle()
    expect(submit().disabled).toBe(false)
    input('data-dast-url', 'https://a:b@nouvelle.exemple.test/')
    await settle()
    expect(submit().disabled).toBe(true)
    input('data-dast-url', 'https://nouvelle.exemple.test/')
    await settle()
    await click(submit())
    expect(callsTo('POST', '/api/dast/targets')[0]?.body).toMatchObject({
      name: 'nouvelle', url: 'https://nouvelle.exemple.test/', owner: 'Équipe', kind: 'permanent', created_via: 'manual',
    })
    expect(w.emitted('created')).toHaveLength(1)
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'success' }))
  })

  it('refus du serveur affiché dans la modale', async () => {
    setUser('admin')
    route('GET', '/api/projects', () => apiFail(500, 'E_INTERNAL'))
    route('POST', '/api/dast/targets', () => apiFail(409, 'E_EXISTS'))
    await mountIn(DastTargetModal, { props: { open: true, prefill: { name: 'pre', url: 'https://pre.exemple.test/' } } })
    await settle()
    input('data-dast-owner', 'Équipe')
    input('data-dast-attestation', 'Autorisé par le propriétaire.')
    await settle()
    await click(document.body.querySelector('[data-dast-submit]')!)
    expect(document.body.querySelector('[data-dast-form-error]')).not.toBeNull()
  })
})
