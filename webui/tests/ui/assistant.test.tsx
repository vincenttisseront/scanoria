// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Assistant « Demander à Scanoria » de l'application React : masqué sans
// connecteur IA, question, flux de la réponse, sources, retour, historique.

import { act, fireEvent, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { apiFail, callsTo, renderApp, route, screen, settle } from './helpers'

const BASE = '/api/assistant/conversations'
const QUESTION = { id: 1, role: 'user', content: 'Que bloque ce gate ?', citations: [], ai: null, unsourced: false }
const ANSWER = {
  id: 2,
  role: 'assistant',
  content: 'Une injection SQL.',
  citations: [{ n: 1, label: 'Résultat', url: '/findings?finding=1' }],
  ai: { task_id: 't', model: 'modele:8b', model_digest: 'abcdef0123456789' },
  unsourced: true,
  vote: null,
}
const conversation = (over: object = {}) => ({ id: 'c1', context_type: 'global', messages: [QUESTION], pending: null, ...over })
const running = { message_id: 2, status: 'running', error: null }

class FakeEventSource {
  static last: FakeEventSource | null = null
  listeners = new Map<string, (e: unknown) => void>()
  onerror: (() => void) | null = null
  closed = false
  constructor(public url: string) {
    FakeEventSource.last = this
  }

  addEventListener(name: string, fn: (e: unknown) => void) {
    this.listeners.set(name, fn)
  }

  close() {
    this.closed = true
  }

  async emit(name: string, data: unknown = {}) {
    act(() => this.listeners.get(name)!({ data: JSON.stringify(data) }))
    await settle()
  }
}

beforeEach(() => {
  FakeEventSource.last = null
  vi.stubGlobal('EventSource', FakeEventSource)
  route('GET', '/api/assistant', () => ({ enabled: true, retention_days: 30 }))
  route('POST', BASE, () => ({ conversation_id: 'c1', message_id: 2 }))
  route('GET', `${BASE}/c1`, () => conversation({ pending: running }))
})

async function open() {
  const r = await renderApp('/help/glossary')
  fireEvent.click(screen.getByTestId('assistant-open'))
  await settle()
  return r
}
const panel = () => within(screen.getByTestId('assistant-panel'))
const button = (name: string) => panel().getByRole('button', { name, hidden: true })
const field = () => screen.getByTestId('assistant-question')

async function ask(text = 'Que bloque ce gate ?') {
  fireEvent.change(field(), { target: { value: text } })
  fireEvent.keyDown(field(), { key: 'Enter' })
  await settle()
}

describe('assistant', () => {
  it('reste masqué sans connecteur IA', async () => {
    route('GET', '/api/assistant', () => ({ enabled: false }))
    await renderApp('/help/glossary')
    expect(screen.queryByTestId('assistant-open')).toBeNull()
  })

  it('envoie la question, affiche la réponse au fil de l’eau puis ses sources', async () => {
    await open()
    await ask()
    expect(callsTo('POST', BASE)[0]!.body).toEqual({ context_type: 'global', question: 'Que bloque ce gate ?' })
    const es = FakeEventSource.last!
    expect(es.url).toBe(`${BASE}/c1/stream?message=2`)
    await es.emit('partial', { text: 'Une injection' })
    expect(screen.getByTestId('assistant-waiting').textContent).toContain('Une injection')
    route('GET', `${BASE}/c1`, () => conversation({ messages: [QUESTION, ANSWER] }))
    await es.emit('done')
    expect(es.closed).toBe(true)
    const answer = screen.getByTestId('assistant-message-assistant')
    expect(answer.textContent).toContain('modele:8b')
    expect(answer.querySelector('a')?.getAttribute('href')).toBe('/findings?finding=1')
    expect(screen.queryByTestId('assistant-waiting')).toBeNull()
  })

  it('poursuit la conversation ouverte, et Maj+Entrée n’envoie rien', async () => {
    route('GET', `${BASE}/c1`, () => conversation({ messages: [QUESTION, ANSWER] }))
    route('POST', `${BASE}/c1/messages`, () => ({ conversation_id: 'c1', message_id: 4 }))
    await open()
    await ask()
    fireEvent.change(field(), { target: { value: 'Et ensuite ?' } })
    fireEvent.keyDown(field(), { key: 'Enter', shiftKey: true })
    await settle()
    expect(callsTo('POST', `${BASE}/c1/messages`)).toHaveLength(0)
    fireEvent.click(button('Envoyer'))
    await settle()
    expect(callsTo('POST', `${BASE}/c1/messages`)[0]!.body).toEqual({ question: 'Et ensuite ?' })
  })

  it('relit la réponse quand le flux est coupé', async () => {
    await open()
    await ask()
    route('GET', `${BASE}/c1`, () => conversation({ messages: [QUESTION, ANSWER] }))
    vi.useFakeTimers()
    try {
      act(() => FakeEventSource.last!.onerror!())
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1600)
      })
    }
    finally {
      vi.useRealTimers()
    }
    await settle()
    expect(screen.getByTestId('assistant-message-assistant')).not.toBeNull()
  })

  it('abandonne après plusieurs relectures ratées et propose de réessayer', async () => {
    await open()
    await ask()
    route('GET', `${BASE}/c1`, () => apiFail(502, 'E_UPSTREAM'))
    vi.useFakeTimers()
    try {
      act(() => FakeEventSource.last!.onerror!())
      await act(async () => {
        await vi.advanceTimersByTimeAsync(4 * 1500 + 100)
      })
      expect(screen.queryByTestId('assistant-waiting')).not.toBeNull()
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1600)
      })
    }
    finally {
      vi.useRealTimers()
    }
    await settle()
    expect(screen.queryByTestId('assistant-waiting')).toBeNull()
    expect(button('Réessayer')).not.toBeNull()
  })

  it('dit pourquoi une question est refusée et garde le texte saisi', async () => {
    route('POST', BASE, () => apiFail(429, 'E_RATE_LIMITED', 'pending'))
    await open()
    await ask()
    expect(document.body.textContent).toContain('La réponse précédente n’est pas encore arrivée.')
    expect((field() as HTMLTextAreaElement).value).toBe('Que bloque ce gate ?')
  })

  it('arrête une réponse et relance une réponse en échec', async () => {
    route('POST', `${BASE}/c1/cancel`, () => undefined)
    route('POST', `${BASE}/c1/retry`, () => ({ conversation_id: 'c1', message_id: 2 }))
    await open()
    await ask()
    route('GET', `${BASE}/c1`, () => conversation({ pending: { message_id: 2, status: 'failed', error: 'cancelled' } }))
    fireEvent.click(button('Arrêter'))
    await settle()
    expect(callsTo('POST', `${BASE}/c1/cancel`)).toHaveLength(1)
    fireEvent.click(button('Réessayer'))
    await settle()
    expect(callsTo('POST', `${BASE}/c1/retry`)).toHaveLength(1)
  })

  it('note une réponse et envoie une correction', async () => {
    route('GET', `${BASE}/c1`, () => conversation({ messages: [QUESTION, ANSWER] }))
    route('POST', '/api/assistant/messages/2/feedback', () => undefined)
    await open()
    await ask()
    const feedback = within(screen.getByTestId('ai-feedback'))
    fireEvent.click(feedback.getByRole('button', { name: 'Utile', hidden: true }))
    await settle()
    expect(callsTo('POST', '/api/assistant/messages/2/feedback')[0]!.body).toEqual({ vote: 1 })
    fireEvent.click(feedback.getByRole('button', { name: 'Corriger', hidden: true }))
    await settle()
    const dialog = screen.getByTestId('ai-correction')
    fireEvent.change(within(dialog).getByRole('textbox', { hidden: true }), { target: { value: ' Faux ' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Enregistrer', hidden: true }))
    await settle()
    expect(callsTo('POST', '/api/assistant/messages/2/feedback')[1]!.body).toEqual({ vote: -1, correction: 'Faux' })
    route('POST', '/api/assistant/messages/2/feedback', () => apiFail(403, 'E_FORBIDDEN'))
    fireEvent.click(feedback.getByRole('button', { name: 'Pas utile', hidden: true }))
    await settle()
    expect(feedback.getByRole('button', { name: 'Pas utile', hidden: true }).getAttribute('aria-pressed')).toBe('true')
  })

  it('rouvre une conversation de l’historique puis la supprime', async () => {
    route('GET', BASE, () => ({ items: [{ id: 'c1', context_type: 'docs', title: 'Ancienne question' }] }))
    route('GET', `${BASE}/c1`, () => conversation({ context_type: 'docs', messages: [QUESTION, ANSWER] }))
    route('DELETE', `${BASE}/c1`, () => undefined)
    await open()
    fireEvent.click(button('Historique'))
    await settle()
    fireEvent.click(within(screen.getByTestId('assistant-history-list')).getByRole('button', { name: /Ancienne question/, hidden: true }))
    await settle()
    expect(screen.getByTestId('assistant-message-user').textContent).toContain('Que bloque')
    fireEvent.click(panel().getAllByRole('button', { name: 'Effacer la conversation', hidden: true })[0]!)
    await settle()
    const confirm = screen.getAllByRole('button', { name: 'Effacer la conversation', hidden: true }).at(-1)!
    fireEvent.click(confirm)
    await settle()
    expect(callsTo('DELETE', `${BASE}/c1`)).toHaveLength(1)
    expect(screen.queryByTestId('assistant-message-user')).toBeNull()
    fireEvent.click(button('Nouvelle conversation'))
  })

  it('signale un historique illisible', async () => {
    route('GET', BASE, () => apiFail(500, 'E_INTERNAL'))
    await open()
    fireEvent.click(button('Historique'))
    await settle()
    expect(screen.queryByTestId('assistant-history-list')).toBeNull()
  })
})
