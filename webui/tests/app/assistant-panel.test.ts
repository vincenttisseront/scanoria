// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) dans la console : panneau « Demander à Scanoria ». Masqué sans
// connecteur ; contexte de la page ; réponse au fil de l'eau avec indicateur
// d'attente et bouton d'arrêt ; réponse marquée IA, citations en liens de la
// console, réponse sans source signalée ; échec et nouvel essai ; refus
// d'un projet « aucun envoi à l'IA » ; retours 👍/👎 par la route de
// l'assistant ; effacement par une modale de la console ; français et anglais.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { createError } from 'h3'
import { bodyText, button, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import AssistantPanel from '~/components/assistant/Panel.vue'
import AssistantLauncher from '~/components/assistant/Launcher.vue'
import DocsPage from '~/pages/docs/[file].vue'
import { contextFromRoute } from '~/composables/useAssistant'

class FakeEventSource {
  static last: FakeEventSource | null = null
  listeners = new Map<string, ((e: MessageEvent) => void)[]>()
  onerror: (() => void) | null = null
  closed = false
  constructor(public url: string) {
    FakeEventSource.last = this
  }

  addEventListener(name: string, cb: (e: MessageEvent) => void) {
    this.listeners.set(name, [...(this.listeners.get(name) ?? []), cb])
  }

  emit(name: string, data: unknown) {
    for (const cb of this.listeners.get(name) ?? []) cb(new MessageEvent(name, { data: JSON.stringify(data) }))
  }

  close() {
    this.closed = true
  }
}

enableAutoUnmount(afterEach)
const original = globalThis.EventSource
beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
  globalThis.EventSource = FakeEventSource as unknown as typeof EventSource
  FakeEventSource.last = null
})
afterEach(() => {
  globalThis.EventSource = original
  resetApi()
  clearBody()
  useState('assistant-enabled-at').value = 0
})

const C = '22222222-2222-4222-8222-222222222222'
const F = '33333333-3333-4333-8333-333333333333'
const answer = {
  id: 2, role: 'assistant', content: 'Requête concaténée [1].', created_at: '2026-11-29T03:00:00Z', unsourced: false, vote: null,
  citations: [{ n: 1, kind: 'finding', ref: F, label: 'high Injection SQL', url: `/findings?finding=${F}` }],
  ai: { task_id: 't2', model: 'qwen-test:14b', model_digest: 'a'.repeat(64) },
}
const question = { id: 1, role: 'user', content: 'Pourquoi ?', created_at: '2026-11-29T03:00:00Z', citations: [], ai: null, unsourced: false, vote: null }
const conv = (messages: unknown[], pending: unknown = null) => ({ id: C, context_type: 'global', context_id: null, locale: 'fr', messages, pending })

async function typeAndSend(w: Awaited<ReturnType<typeof mountIn>>, text: string) {
  await w.find('textarea').setValue(text)
  await click(button('Envoyer'))
}

describe('assistant « Demander à Scanoria » (I21)', () => {
  it('sans connecteur : aucun bouton ni panneau', async () => {
    route('GET', '/api/assistant', () => ({ enabled: false }))
    await mountIn(AssistantLauncher)
    await settle()
    expect(document.body.querySelector('[data-testid="assistant-open"]')).toBeNull()
  })

  it('avec connecteur : le bouton ouvre le panneau', async () => {
    route('GET', '/api/assistant', () => ({ enabled: true }))
    await mountIn(AssistantLauncher)
    await settle()
    await click(document.body.querySelector('[data-testid="assistant-open"]')!)
    expect(document.body.querySelector('[data-testid="assistant-panel"]')).not.toBeNull()
    expect(bodyText()).toContain('il n’agit jamais')
  })

  it('question, réponse au fil de l’eau, citation et marque IA', async () => {
    let state = conv([question], { message_id: 1, task_id: 't2', status: 'running', error: null })
    route('POST', '/api/assistant/conversations', () => ({ conversation_id: C, message_id: 1, task_id: 't2' }))
    route('GET', `/api/assistant/conversations/${C}`, () => state)
    route('POST', `/api/assistant/conversations/${C}/cancel`, () => ({ cancelled: true }))
    const w = await mountIn(AssistantPanel)
    await settle()
    await typeAndSend(w, 'Pourquoi ?')
    expect(callsTo('POST', '/api/assistant/conversations')[0]!.body).toEqual({ context_type: 'global', question: 'Pourquoi ?' })
    expect(FakeEventSource.last!.url).toBe(`/api/assistant/conversations/${C}/stream?message=1`)
    FakeEventSource.last!.emit('partial', { text: 'Requête conca' })
    await settle()
    expect(bodyText()).toContain('Requête conca')
    expect(bodyText()).toContain('Réponse en cours')
    expect(document.body.querySelector('[data-testid="assistant-waiting"] .animate-spin')).not.toBeNull()
    state = conv([question, answer])
    FakeEventSource.last!.emit('done', { message: answer })
    await settle()
    expect(FakeEventSource.last!.closed).toBe(true)
    const link = document.body.querySelector('[data-testid="assistant-citations"] a')!
    expect(link.getAttribute('href')).toBe(`/findings?finding=${F}`)
    expect(link.textContent).toContain('[1] high Injection SQL')
    expect(bodyText()).toContain(`proposé par IA · qwen-test:14b · ${'a'.repeat(12)}`)
    expect(document.body.querySelector('[data-testid="assistant-waiting"]')).toBeNull()
  })

  it('retour 👍 par la route de l’assistant, sans identifiant de tâche', async () => {
    route('GET', '/api/assistant/conversations', () => ({ items: [{ id: C, context_type: 'global', updated_at: '2026-11-29T03:00:00Z', title: 'Pourquoi ?' }] }))
    route('GET', `/api/assistant/conversations/${C}`, () => conv([question, answer]))
    route('POST', '/api/assistant/messages/2/feedback', () => ({ ok: true }))
    await mountIn(AssistantPanel)
    await settle()
    await click(button('Historique'))
    expect(bodyText()).toContain('effacées après 30 jours')
    await click(Array.from(document.body.querySelectorAll('[data-testid="assistant-history-list"] button')).at(-1)!)
    await click(document.body.querySelector('[data-testid="ai-vote-up"]')!)
    expect(callsTo('POST', '/api/assistant/messages/2/feedback')[0]!.body).toEqual({ vote: 1 })
  })

  it('réponse sans source signalée ; échec puis nouvel essai ; arrêt', async () => {
    const unsourced = { ...answer, citations: [], unsourced: true }
    let state = conv([question], { message_id: 1, task_id: 't1', status: 'failed', error: 'timeout' })
    route('GET', '/api/assistant/conversations', () => ({ items: [{ id: C, context_type: 'global', updated_at: '2026-11-29T03:00:00Z', title: 'Pourquoi ?' }] }))
    route('GET', `/api/assistant/conversations/${C}`, () => state)
    route('POST', `/api/assistant/conversations/${C}/retry`, () => {
      state = conv([question], { message_id: 1, task_id: 't3', status: 'queued', error: null })
      return { conversation_id: C, message_id: 1, task_id: 't3' }
    })
    route('POST', `/api/assistant/conversations/${C}/cancel`, () => ({ cancelled: true }))
    await mountIn(AssistantPanel)
    await settle()
    await click(button('Historique'))
    await click(Array.from(document.body.querySelectorAll('[data-testid="assistant-history-list"] button')).at(-1)!)
    expect(bodyText()).toContain('Pas de réponse')
    await click(button('Réessayer'))
    expect(callsTo('POST', `/api/assistant/conversations/${C}/retry`).length).toBe(1)
    expect(bodyText()).toContain('En attente du serveur IA')
    await click(button('Arrêter'))
    expect(callsTo('POST', `/api/assistant/conversations/${C}/cancel`).length).toBe(1)
    state = conv([question, unsourced])
    await click(button('Historique'))
    await click(Array.from(document.body.querySelectorAll('[data-testid="assistant-history-list"] button')).at(-1)!)
    expect(document.body.querySelector('[data-testid="assistant-unsourced"]')).not.toBeNull()
    expect(bodyText()).toContain('Aucune source vérifiable')
  })

  it('projet « aucun envoi à l’IA » : refus expliqué', async () => {
    route('POST', '/api/assistant/conversations', () => {
      throw createError({ statusCode: 409, statusMessage: 'E_PRECONDITION', data: { code: 'E_PRECONDITION', reason: 'ai-opt-out' } })
    })
    const w = await mountIn(AssistantPanel)
    await settle()
    await typeAndSend(w, 'Quels risques ?')
    expect(bodyText()).toContain('aucun envoi à l’IA')
  })

  it('effacement par une modale de la console', async () => {
    route('GET', '/api/assistant/conversations', () => ({ items: [{ id: C, context_type: 'global', updated_at: '2026-11-29T03:00:00Z', title: 'Pourquoi ?' }] }))
    route('GET', `/api/assistant/conversations/${C}`, () => conv([question, answer]))
    route('DELETE', `/api/assistant/conversations/${C}`, () => null)
    await mountIn(AssistantPanel)
    await settle()
    await click(button('Historique'))
    await click(Array.from(document.body.querySelectorAll('[data-testid="assistant-history-list"] button')).at(-1)!)
    await click(button('Effacer la conversation'))
    expect(bodyText()).toContain('Effacer cette conversation ?')
    await click(button('Confirmer'))
    expect(callsTo('DELETE', `/api/assistant/conversations/${C}`).length).toBe(1)
    expect(document.body.querySelector('[data-testid="assistant-message-user"]')).toBeNull()
  })

  it('en anglais', async () => {
    await setLocale('en')
    await mountIn(AssistantPanel)
    await settle()
    expect(bodyText()).toContain('Read-only: nothing is done on your behalf.')
    expect(bodyText()).toContain('all projects (metadata only)')
  })

  it('page de documentation : sections en texte brut, section citée en évidence', async () => {
    route('GET', '/api/assistant/docs/GUIDE.md', () => ({ file: 'GUIDE.md', sections: [{ anchor: 'a', heading: 'Titre A', text: '<b>pas du HTML</b>' }] }))
    await mountIn(DocsPage, { route: '/docs/GUIDE.md#a' })
    await settle()
    expect(bodyText()).toContain('<b>pas du HTML</b>')
    expect(document.body.querySelector('#doc-a')!.className).toContain('border-primary')
  })
})

describe('contexte de la page', () => {
  it('projet, analyse, résultat ou aucun', () => {
    expect(contextFromRoute(`/projects/${C}`, {})).toEqual({ type: 'project', id: C })
    expect(contextFromRoute(`/scans/${C}`, {})).toEqual({ type: 'scan', id: C })
    expect(contextFromRoute('/findings', { finding: F, project_id: C })).toEqual({ type: 'finding', id: F })
    expect(contextFromRoute('/findings', { scan_id: C })).toEqual({ type: 'scan', id: C })
    expect(contextFromRoute('/findings', { project_id: C })).toEqual({ type: 'project', id: C })
    expect(contextFromRoute('/projects/new', {})).toBeNull()
    expect(contextFromRoute('/system', {})).toBeNull()
    expect(contextFromRoute('/findings', { project_id: 'x' })).toBeNull()
  })
})
