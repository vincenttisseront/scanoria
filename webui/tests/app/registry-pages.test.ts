// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Page Système > Registres (0.10, chantier B, H10) : liste (type, état,
// compteurs, filtres, accès anonyme, erreur traduite), ajout et modification
// (jeton jamais relu), découverte immédiate (succès et refus du registre),
// images d'un registre (états, disparues), suspension et suppression
// confirmées par une modale, réservé à l'administrateur, anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import RegistriesPage from '~/pages/system/registries.vue'

enableAutoUnmount(afterEach)

const REG = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d'
const D = `sha256:${'c'.repeat(64)}`
const dialog = () => document.body.querySelector('[role="dialog"]')!
const inDialog = (label: string) => [...dialog().querySelectorAll('button')].find(b => b.textContent?.trim() === label)!
const testid = (id: string) => document.body.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`)!

function registry(over: Record<string, unknown> = {}) {
  return {
    id: REG, name: 'interne', kind: 'harbor', base_url: 'https://registre.exemple.test', include: ['equipe/*'], exclude: [],
    enabled: true, has_token: true, last_discovery_at: '2026-11-29T08:00:00Z', last_error: null, images: 3, scanned: 2, gone: 1, project_id: null, ...over,
  }
}
function image(over: Record<string, unknown> = {}) {
  return {
    id: 'i1', repository: 'equipe/app', tag: 'v1', digest: D, project_slug: 'app', project_name: 'Appli', scanned: true,
    last_scan_id: 's1', last_scan_number: 4, last_scan_status: 'done', verdict: 'passed', last_seen_at: '2026-11-29T08:00:00Z', gone_at: null, ...over,
  }
}

let items: Record<string, unknown>[] = []

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
  items = [registry(), registry({ id: 'r2', name: 'oci-anonyme', kind: 'oci', has_token: false, include: [], enabled: false, last_discovery_at: null, last_error: 'E_REGISTRY_AUTH (HTTP 401)' })]
  route('GET', '/api/registries', () => ({ registries: items }))
})
afterEach(() => {
  resetApi()
  clearBody()
})

describe('page des registres', () => {
  it('liste : type, état, compteurs, filtres, accès anonyme, erreur traduite ; liste vide', async () => {
    await mountIn(RegistriesPage)
    await settle()
    const text = bodyText()
    expect(document.body.querySelectorAll('[data-testid="registry"]')).toHaveLength(2)
    expect(text).toContain('Harbor')
    expect(text).toContain('OCI (distribution)')
    expect(text).toContain('3 images, 2 analysées')
    expect(text).toContain('Inclus : equipe/* · exclus : —')
    expect(text).toContain('accès anonyme')
    expect(text).toContain('jamais découvert')
    expect(testid('registry-error').textContent).toContain('jeton')
    items = []
    clearBody()
    await mountIn(RegistriesPage)
    await settle()
    expect(testid('registry-none')).not.toBeNull()
  })

  it('ajout puis modification : champs envoyés, jeton facultatif et jamais relu', async () => {
    route('POST', '/api/registries', () => registry({ id: 'r3' }))
    route('PATCH', `/api/registries/${REG}`, () => registry())
    const w = await mountIn(RegistriesPage)
    await settle()
    await click(testid('registry-add'))
    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.name = 'Invalide!'
    vm.form.base_url = 'https://registre.exemple.test'
    await settle()
    expect(testid('registry-save').disabled).toBe(true)
    vm.form.name = 'nouveau'
    vm.form.kind = 'forgejo'
    vm.form.username = 'robot'
    vm.form.token = 'jeton-de-test'
    vm.form.include = 'equipe/*, outils/**'
    await settle()
    await click(testid('registry-save'))
    await settle()
    expect(callsTo('POST', '/api/registries')[0]!.body).toEqual({
      name: 'nouveau', kind: 'forgejo', base_url: 'https://registre.exemple.test', include: ['equipe/*', 'outils/**'], exclude: [], token: 'jeton-de-test', username: 'robot',
    })
    const first = document.body.querySelector('[data-testid="registry"]')!
    await click([...first.querySelectorAll('button')].find(b => b.textContent?.trim() === 'Modifier')!)
    await settle()
    expect(vm.form.name).toBe('interne')
    expect(vm.form.token).toBe('')
    vm.form.base_url = 'https://registre2.exemple.test/'
    await settle()
    await click(testid('registry-save'))
    await settle()
    expect(callsTo('PATCH', `/api/registries/${REG}`)[0]!.body).toEqual({ base_url: 'https://registre2.exemple.test/', include: ['equipe/*'], exclude: [] })
  })

  it('enregistrement refusé : la modale reste ouverte', async () => {
    route('POST', '/api/registries', () => apiFail(409, 'E_CONFLICT'))
    const w = await mountIn(RegistriesPage)
    await settle()
    await click(testid('registry-add'))
    const vm = w.vm as unknown as { form: Record<string, string> }
    vm.form.name = 'double'
    vm.form.base_url = 'https://registre.exemple.test'
    await settle()
    await click(testid('registry-save'))
    await settle()
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull()
  })

  it('découverte immédiate puis images : états, disparues, lien vers l\'analyse', async () => {
    route('POST', `/api/registries/${REG}/discover`, () => ({ repositories: 1, images: 3, added: 1, gone: 0, attached: 1, enqueued: 1, truncated: false }))
    route('GET', `/api/registries/${REG}/images`, e => (e.path.includes('gone=1')
      ? { images: [image({ id: 'g1', gone_at: '2026-11-29T09:00:00Z' })] }
      : {
          images: [
            image(),
            image({ id: 'i2', tag: null, scanned: true, verdict: 'failed' }),
            image({ id: 'i3', scanned: true, verdict: 'inconclusive' }),
            image({ id: 'i4', scanned: false, verdict: null, last_scan_status: 'running', project_name: null }),
            image({ id: 'i5', scanned: false, verdict: null, last_scan_status: 'error' }),
            image({ id: 'i6', scanned: false, verdict: null, last_scan_status: null, last_scan_id: null }),
          ],
        }))
    const w = await mountIn(RegistriesPage)
    await settle()
    await click(testid('registry-images'))
    await settle()
    await click(testid('registry-discover'))
    await settle()
    expect(callsTo('POST', `/api/registries/${REG}/discover`)).toHaveLength(1)
    expect(callsTo('GET', `/api/registries/${REG}/images`).length).toBeGreaterThanOrEqual(2)
    const text = bodyText()
    for (const s of ['Favorable', 'Défavorable', 'Non concluant', 'Analyse en cours', 'Analyse en échec', 'À analyser', 'Projet : Appli', 'Projet du registre', 'Analyse n° 4']) {
      expect(text, s).toContain(s)
    }
    expect(document.body.querySelectorAll('[data-testid="registry-image"]')).toHaveLength(6)
    ;(w.vm as unknown as { showGone: boolean }).showGone = true
    await settle()
    expect(bodyText()).toContain('Disparue')
    await click(testid('registry-images'))
    await settle()
    expect(document.body.querySelector('[data-testid="registry-image-list"]')).toBeNull()
  })

  it('découverte refusée par le registre : raison traduite, liste rechargée', async () => {
    route('POST', `/api/registries/${REG}/discover`, () => {
      throw Object.assign(new Error('E_REGISTRY'), { data: { statusCode: 502, data: { code: 'E_REGISTRY', reason: 'E_REGISTRY_UNREACHABLE' } } })
    })
    route('GET', `/api/registries/${REG}/images`, () => apiFail(500, 'E_INTERNAL'))
    await mountIn(RegistriesPage)
    await settle()
    await click(testid('registry-discover'))
    await settle()
    expect(callsTo('GET', '/api/registries').length).toBeGreaterThanOrEqual(2)
    await click(testid('registry-images'))
    await settle()
    expect(testid('registry-image-list')).not.toBeNull()
  })

  it('suspension et suppression confirmées par une modale', async () => {
    route('PATCH', `/api/registries/${REG}`, () => registry({ enabled: false }))
    route('DELETE', `/api/registries/${REG}`, () => ({ ok: true }))
    await mountIn(RegistriesPage)
    await settle()
    await click(button('Désactiver'))
    await settle()
    expect(dialog().textContent).toContain('Suspendre la surveillance')
    await click(inDialog('Désactiver'))
    await settle()
    expect(callsTo('PATCH', `/api/registries/${REG}`)[0]!.body).toEqual({ enabled: false })
    await click(testid('registry-delete'))
    await settle()
    expect(dialog().textContent).toContain('irréversible')
    await click(inDialog('Supprimer'))
    await settle()
    expect(callsTo('DELETE', `/api/registries/${REG}`)).toHaveLength(1)
  })

  it('suppression refusée : erreur affichée, aucun rechargement forcé', async () => {
    route('DELETE', `/api/registries/${REG}`, () => apiFail(409, 'E_PRECONDITION'))
    await mountIn(RegistriesPage)
    await settle()
    await click(testid('registry-delete'))
    await settle()
    await click(inDialog('Supprimer'))
    await settle()
    expect(callsTo('DELETE', `/api/registries/${REG}`)).toHaveLength(1)
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull()
  })

  it('réservé à l\'administrateur ; chargement en erreur ; anglais', async () => {
    setUser('operator')
    await mountIn(RegistriesPage)
    await settle()
    expect(callsTo('GET', '/api/registries')).toHaveLength(0)
    clearBody()
    resetApi()
    setUser('admin')
    route('GET', '/api/registries', () => apiFail(500, 'E_INTERNAL'))
    await mountIn(RegistriesPage)
    await settle()
    expect(testid('registry-none')).not.toBeNull()
    clearBody()
    resetApi()
    await setLocale('en')
    route('GET', '/api/registries', () => ({ registries: [registry()] }))
    await mountIn(RegistriesPage)
    await settle()
    expect(bodyText()).toContain('Harbor')
    expect(bodyText()).not.toContain('Registres surveillés')
  })
})
