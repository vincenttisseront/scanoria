// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// « Tester Ollama maintenant » (Système › IA) : bouton réservé à
// l'administrateur, demande déposée puis suivie jusqu'au résultat, étapes
// traduites (codes réseau, TLS, version, modèles, génération), service IA
// resté sur une version antérieure, état non pris en charge, erreur de l'API.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { mockNuxtImport } from '@nuxt/test-utils/runtime'
import { apiFail, bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import AiConnectionTest from '~/components/ai/ConnectionTest.vue'

const { toastAdd } = vi.hoisted(() => ({ toastAdd: vi.fn() }))
mockNuxtImport('useToast', () => () => ({ add: toastAdd }))

enableAutoUnmount(afterEach)

beforeEach(async () => {
  await setLocale('fr')
  setUser('admin')
  toastAdd.mockClear()
})
afterEach(() => {
  resetApi()
  clearBody()
})

type Steps = { step: string, status: string, ms: number | null, detail: Record<string, unknown> }[]
const test = (state: string, steps: Steps = [], patch: Record<string, unknown> = {}) => ({
  console_version: '1.1.9',
  test: {
    id: 't1', state, error: null, steps, model: 'qwen-test:14b', service_version: '1.1.9', version_mismatch: false,
    created_at: '2026-12-03T18:00:00Z', finished_at: state === 'pending' || state === 'running' ? null : '2026-12-03T18:00:05Z', ...patch,
  },
})

const OK_STEPS: Steps = [
  { step: 'addresses', status: 'ok', ms: null, detail: { addresses: '192.0.2.10' } },
  { step: 'tcp', status: 'ok', ms: 1, detail: { port: 11434, results: '192.0.2.10=ok 1 ms', code: null } },
  { step: 'tls', status: 'ok', ms: 12, detail: { verified: true, protocol: 'TLSv1.3', subject: 'ollama.exemple.test', valid_to: 'Dec  4 2026' } },
  { step: 'version', status: 'ok', ms: 3, detail: { version: '0.12.3' } },
  { step: 'tags', status: 'ok', ms: 4, detail: { models: 3, model: 'qwen-test:14b', present: true } },
  { step: 'generation', status: 'ok', ms: 15_400, detail: { first_word_ms: 14_800 } },
]

describe('test de connexion Ollama', () => {
  it('lance le test, suit la demande jusqu’au résultat et affiche chaque étape', async () => {
    let posted = false
    let reads = 0
    route('GET', '/api/ai/connection-test', () => (!posted ? { test: null, console_version: '1.1.9' } : reads++ < 1 ? test('running') : test('done', OK_STEPS)))
    route('POST', '/api/ai/connection-test', () => {
      posted = true
      return { id: 't1' }
    })
    const wrapper = await mountIn(AiConnectionTest, { props: { canRun: true } })
    await settle()
    expect(bodyText()).not.toContain('Test en cours')
    await click(button('Tester Ollama maintenant'))
    // Un tour de sondage (1,5 s) entre « en cours » et le résultat.
    await vi.waitFor(() => expect(wrapper.emitted('done')).toBeTruthy(), { timeout: 8000, interval: 100 })
    await settle()
    expect(callsTo('POST', '/api/ai/connection-test')).toHaveLength(1)
    const text = bodyText()
    expect(text).toContain('Connexion au serveur Ollama vérifiée de bout en bout.')
    expect(text).toContain('port 11434 joignable (192.0.2.10=ok 1 ms)')
    expect(text).toContain('TLSv1.3, certificat de ollama.exemple.test')
    expect(text).toContain('Ollama 0.12.3')
    expect(text).toContain('3 modèles sur le serveur')
    expect(text).toContain('premier mot après 15 s')
    expect(text).toContain('Test fait par le service IA en version 1.1.9.')
    expect(wrapper.emitted('done')).toBeTruthy()
  })

  it('échecs traduits : TCP refusé, TLS refusé, version, modèle absent, génération, étapes sautées', async () => {
    route('GET', '/api/ai/connection-test', () => test('failed', [
      { step: 'addresses', status: 'ok', ms: null, detail: { addresses: '192.0.2.10' } },
      { step: 'tcp', status: 'fail', ms: null, detail: { port: 11434, results: '192.0.2.10=ECONNREFUSED', code: 'ECONNREFUSED' } },
      { step: 'tls', status: 'fail', ms: 8, detail: { code: 'DEPTH_ZERO_SELF_SIGNED_CERT', verified: true } },
      { step: 'version', status: 'fail', ms: 9, detail: { code: 'request:ECONNRESET version:timeout' } },
      { step: 'tags', status: 'warn', ms: 4, detail: { models: 2, model: 'qwen-test:14b', present: false } },
      { step: 'generation', status: 'fail', ms: 180_000, detail: { code: 'first-chunk:timeout', first_word_ms: null, limit_s: 180 } },
    ], { version_mismatch: true, service_version: '1.1.7' }))
    await mountIn(AiConnectionTest, { props: { canRun: true } })
    await settle()
    const text = bodyText()
    expect(text).toContain('Le test a échoué')
    expect(text).toContain('port 11434 : connexion refusée')
    expect(text).toContain('certificat autosigné refusé')
    expect(text).toContain('requête envoyée, aucune réponse du serveur, connexion coupée par l’autre côté')
    expect(text).toContain('2 modèles sur le serveur, mais pas qwen-test:14b')
    expect(text).toContain('premier mot attendu 180 s au plus')
    expect(text).toContain('Le service IA est en 1.1.7 et la console en 1.1.9')
  })

  it('étapes sautées, TLS non vérifié, aucune adresse', async () => {
    route('GET', '/api/ai/connection-test', () => test('failed', [
      { step: 'addresses', status: 'fail', ms: null, detail: { addresses: null } },
      { step: 'tcp', status: 'skipped', ms: null, detail: {} },
      { step: 'tls', status: 'warn', ms: 10, detail: { verified: false, protocol: 'TLSv1.3', subject: null, valid_to: null } },
      { step: 'version', status: 'skipped', ms: null, detail: {} },
      { step: 'tags', status: 'fail', ms: 3, detail: { code: 'http-502' } },
      { step: 'generation', status: 'skipped', ms: null, detail: { reason: 'no-model' } },
    ]))
    await mountIn(AiConnectionTest, { props: { canRun: true } })
    await settle()
    const text = bodyText()
    expect(text).toContain('aucune adresse épinglée')
    expect(text).toContain('non tentée après l’échec précédent')
    expect(text).toContain('non vérifié (choix de l’administrateur)')
    expect(text).toContain('passerelle en erreur (502)')
    expect(text).toContain('aucun modèle de rédaction retenu ou présent')
  })

  it('service IA arrêté ou ancien : état explicite ; opérateur sans bouton', async () => {
    route('GET', '/api/ai/connection-test', () => test('not-picked', [], { service_version: null }))
    await mountIn(AiConnectionTest, { props: { canRun: false } })
    await settle()
    expect(bodyText()).toContain('n’a pas pris le test en charge')
    expect(bodyText()).not.toContain('Tester Ollama maintenant')
  })

  it('erreur de l’API à la demande : message, plus d’attente ; lecture en échec : rien d’affiché', async () => {
    route('GET', '/api/ai/connection-test', () => apiFail(500, 'E_INTERNAL'))
    route('POST', '/api/ai/connection-test', () => apiFail(409, 'E_UNAVAILABLE'))
    await mountIn(AiConnectionTest, { props: { canRun: true } })
    await settle()
    expect(bodyText()).not.toContain('Test en cours')
    await click(button('Tester Ollama maintenant'))
    await settle()
    expect(toastAdd).toHaveBeenCalledWith(expect.objectContaining({ color: 'error' }))
    expect(button('Tester Ollama maintenant').disabled).toBe(false)
  })
})
