// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Catalogues privés dans la console (0.10, chantier C, F15) : liste (origine,
// module masqué, dernière erreur), ajout avec empreinte calculée puis
// confirmée, clé privée refusée, actualisation et téléversement suivis,
// désactivation et retrait bloqués par un module installé (modale), retrait
// confirmé, changement de clé, SDK téléchargé, anglais.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import PrivatePage from '~/pages/catalog/private.vue'

enableAutoUnmount(afterEach)

const CAT = '7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f'
const FP = 'ab'.repeat(32)
const dialog = () => document.body.querySelector('[role="dialog"]')!
const inDialog = (label: string) => [...dialog().querySelectorAll('button')].find(b => b.textContent?.trim() === label)!

function catalog(over: Record<string, unknown> = {}) {
  return {
    id: CAT, name: 'entreprise', origin: 'private:entreprise', fingerprint: FP, index_url: 'https://catalogue.exemple.test/scanoria',
    enabled: true, index_version: 3, last_refresh_at: '2026-11-29T08:00:00Z', last_error: null, added_at: '2026-11-29T07:00:00Z',
    published: { version: 3, published_at: '2026-11-29T08:00:00Z', modules: 2 },
    modules: [
      { id: 'outil-maison', name: 'Outil maison', version: '1.0.0', type: 'scanner', shadowed: false },
      { id: 'gitleaks', name: 'Faux gitleaks', version: '9.0.0', type: 'scanner', shadowed: true },
    ],
    installed: [], pending: null, ...over,
  }
}

function fakeClock(): void {
  vi.useFakeTimers({ toFake: ['setTimeout', 'setInterval', 'clearTimeout', 'clearInterval'] })
}
async function drive(rounds = 3): Promise<void> {
  for (let i = 0; i < rounds; i++) await vi.advanceTimersByTimeAsync(2100)
  await settle()
}
function request(id: string, final: Record<string, unknown> = { status: 'ok', code: 'OK' }) {
  route('GET', `/api/requests/${id}`, () => ({ id, type: 'set-private-catalog', step: null, message: null, output: null, ...final }))
}

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  resetApi()
  clearBody()
})

describe('catalogues privés', () => {
  it('liste : origine, module masqué, erreur traduite, aucun catalogue', async () => {
    let items = [catalog({ last_error: 'E_PRIVCAT_SIGNATURE: signature' }), catalog({ id: 'c2', name: 'hors-ligne', origin: 'private:hors-ligne', index_url: null, published: null, modules: [], enabled: false })]
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: 'cd'.repeat(32), max: 20, catalogs: items }))
    await mountIn(PrivatePage)
    await settle()
    const text = bodyText()
    expect(text).toContain('private:entreprise')
    expect(text).toContain('masqué par un module officiel')
    expect(text).toContain('Signature de l’index privé invalide')
    expect(text).toContain('téléversement seulement')
    expect(text).toContain('pas encore publié')
    expect(text).toContain('AB:AB:AB')
    items = []
    clearBody()
    await mountIn(PrivatePage)
    await settle()
    expect(bodyText()).toContain('Aucun catalogue privé.')
  })

  it('erreur de chargement affichée', async () => {
    route('GET', '/api/catalog/private', () => apiFail(403, 'E_FORBIDDEN'))
    await mountIn(PrivatePage)
    await settle()
    expect(document.body.querySelector('[role="alert"], .text-error, [data-slot="title"]')).not.toBeNull()
  })

  it('ajout : empreinte calculée, comparée et confirmée, puis suivi de la demande', async () => {
    fakeClock()
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [] }))
    route('POST', '/api/catalog/private/fingerprint', () => ({ fingerprint: FP }))
    route('POST', '/api/catalog/private', () => ({ id: CAT, fingerprint: FP, request_id: 'q1' }))
    request('q1')
    const w = await mountIn(PrivatePage)
    await settle()
    await click(button('Ajouter un catalogue privé'))
    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.name = 'entreprise'
    vm.form.public_key = `-----BEGIN PUBLIC KEY-----\n${'A'.repeat(60)}\n-----END PUBLIC KEY-----`
    vm.form.index_url = 'https://catalogue.exemple.test/scanoria'
    await settle()
    expect(inDialog('Confirmer').disabled).toBe(true)
    await click(inDialog('Calculer l’empreinte'))
    expect(dialog().textContent).toContain('AB:AB')
    expect(inDialog('Confirmer').disabled).toBe(true)
    await click(dialog().querySelector('[role="checkbox"]')!)
    await click(inDialog('Confirmer'))
    await drive()
    expect(callsTo('POST', '/api/catalog/private')[0]!.body).toEqual({ name: 'entreprise', public_key: vm.form.public_key, fingerprint: FP, index_url: 'https://catalogue.exemple.test/scanoria' })
    expect(callsTo('GET', '/api/requests/q1').length).toBeGreaterThan(0)
  })

  it('clé privée collée : refus expliqué, rien envoyé', async () => {
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [] }))
    route('POST', '/api/catalog/private/fingerprint', () => {
      throw Object.assign(new Error('x'), { statusCode: 400, data: { code: 'E_PRIVCAT_KEY', reason: 'private-key' } })
    })
    const w = await mountIn(PrivatePage)
    await settle()
    await click(button('Ajouter un catalogue privé'))
    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.public_key = 'x'.repeat(60)
    await settle()
    await click(inDialog('Calculer l’empreinte'))
    expect(callsTo('POST', '/api/catalog/private')).toHaveLength(0)
    expect(dialog().textContent).not.toContain('AB:AB')
  })

  it('désactivation et retrait bloqués par un module installé', async () => {
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [catalog({ installed: ['outil-maison'] })] }))
    await mountIn(PrivatePage)
    await settle()
    await click(button('Désactiver'))
    expect(dialog().textContent).toContain('Le catalogue privé entreprise est utilisé')
    expect(dialog().querySelector('a[href="/catalog/outil-maison"]')).not.toBeNull()
    await click(inDialog('Fermer'))
    await click(button('Retirer'))
    expect(dialog().textContent).toContain('outil-maison')
    expect(callsTo('PATCH', `/api/catalog/private/${CAT}`)).toHaveLength(0)
    expect(callsTo('DELETE', `/api/catalog/private/${CAT}`)).toHaveLength(0)
  })

  it('désactivation refusée par le serveur : même modale', async () => {
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [catalog()] }))
    route('PATCH', `/api/catalog/private/${CAT}`, () => {
      throw Object.assign(new Error('x'), { statusCode: 409, data: { code: 'E_PRIVCAT_IN_USE', modules: ['outil-tardif'] } })
    })
    await mountIn(PrivatePage)
    await settle()
    await click(button('Désactiver'))
    expect(dialog().textContent).toContain('outil-tardif')
  })

  it('activation, actualisation et retrait confirmé, suivis', async () => {
    fakeClock()
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [catalog({ enabled: false }), catalog({ id: 'c2', name: 'autre' })] }))
    route('PATCH', `/api/catalog/private/${CAT}`, () => ({ id: CAT, request_id: 'q2', key_changed: false }))
    request('q2')
    route('POST', '/api/catalog/private/c2/refresh', () => ({ id: 'c2', request_id: 'q3' }))
    request('q3', { status: 'error', code: 'E_PRIVCAT_SOURCE' })
    route('DELETE', '/api/catalog/private/c2', () => ({ id: 'c2', request_id: 'q4' }))
    request('q4')
    await mountIn(PrivatePage)
    await settle()
    await click(button('Activer'))
    await drive()
    expect(callsTo('PATCH', `/api/catalog/private/${CAT}`)[0]!.body).toEqual({ enabled: true })
    await click(button('Actualiser'))
    await drive()
    expect(callsTo('POST', '/api/catalog/private/c2/refresh')).toHaveLength(1)
    await click(button('Retirer'))
    expect(inDialog('Retirer').disabled).toBe(true)
    await click(dialog().querySelector('[role="checkbox"]')!)
    await click(inDialog('Retirer'))
    await drive()
    expect(callsTo('DELETE', '/api/catalog/private/c2')).toHaveLength(1)
  })

  it('téléversement d’un index signé', async () => {
    fakeClock()
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [catalog({ index_url: null })] }))
    route('PUT', `/api/catalog/private/${CAT}/upload`, () => ({ id: CAT, request_id: 'q5', upload_id: 'u1', size: 4 }))
    request('q5')
    const w = await mountIn(PrivatePage)
    await settle()
    await click(button('Téléverser un index signé'))
    const input = dialog().querySelector('input[type="file"]') as HTMLInputElement
    expect(dialog().querySelector('label[for="private-catalog-upload"]')).not.toBeNull()
    const file = new File(['tar!'], 'index-prive.tar', { type: 'application/x-tar' })
    Object.defineProperty(input, 'files', { value: [file] })
    input.dispatchEvent(new Event('change'))
    await settle()
    expect((w.vm as unknown as { uploadFile: File | null }).uploadFile?.name).toBe('index-prive.tar')
    await click(inDialog('Téléverser un index signé'))
    await drive()
    expect(callsTo('PUT', `/api/catalog/private/${CAT}/upload`)).toHaveLength(1)
  })

  it('changement de clé : avertissement, empreinte confirmée', async () => {
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [catalog()] }))
    route('POST', '/api/catalog/private/fingerprint', () => ({ fingerprint: 'cd'.repeat(32) }))
    route('PATCH', `/api/catalog/private/${CAT}`, () => ({ id: CAT, request_id: null, key_changed: true }))
    const w = await mountIn(PrivatePage)
    await settle()
    await click(button('Changer la clé'))
    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.public_key = 'y'.repeat(60)
    await settle()
    await click(inDialog('Calculer l’empreinte'))
    expect(dialog().textContent).toContain('une alerte sera envoyée')
    await click(dialog().querySelector('[role="checkbox"]')!)
    await click(inDialog('Confirmer'))
    expect(callsTo('PATCH', `/api/catalog/private/${CAT}`)[0]!.body).toEqual({ public_key: 'y'.repeat(60), fingerprint: 'cd'.repeat(32) })
  })

  it('SDK téléchargé, erreur signalée', async () => {
    // Horloge simulée : la libération différée de l'URL ne court pas après le test.
    fakeClock()
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [] }))
    // Seul le SDK passe par ce faux fetch : depuis nuxt 4.7, $fetch lit le fetch global à
    // chaque appel, et la liste des catalogues doit garder ses réponses simulées.
    const realFetch = globalThis.fetch
    const sdkMock = vi.fn(async () => new Response('#!/bin/sh\n', { status: 200 }))
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
      String(input) === '/api/catalog/sdk' ? sdkMock() : realFetch(input, init))
    vi.stubGlobal('fetch', fetchMock)
    vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:sdk')
    vi.spyOn(URL, 'revokeObjectURL').mockReturnValue(undefined)
    const save = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    await mountIn(PrivatePage)
    await settle()
    await click(button('Télécharger le SDK'))
    expect(fetchMock).toHaveBeenCalledWith('/api/catalog/sdk', { credentials: 'same-origin' })
    expect(save).toHaveBeenCalledTimes(1)
    sdkMock.mockImplementationOnce(async () => new Response('{"code":"E_UNAVAILABLE"}', { status: 503 }))
    await click(button('Télécharger le SDK'))
    expect(sdkMock).toHaveBeenCalledTimes(2)
  })

  it('anglais', async () => {
    await setLocale('en')
    route('GET', '/api/catalog/private', () => ({ official_fingerprint: null, max: 20, catalogs: [catalog()] }))
    await mountIn(PrivatePage)
    await settle()
    expect(bodyText()).toContain('Private catalogs')
    expect(bodyText()).toContain('hidden by an official module')
  })
})
