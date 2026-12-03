// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// État du serveur IA lu dans le journal des appels : un serveur lent
// (délais dépassés alors qu'il répond) n'est jamais annoncé injoignable.

import { describe, expect, it } from 'vitest'
import { circuitOpenFromCalls, serverStateFromCalls, SLOW_STATE_MS } from '../../server/ai/queue'
import { OllamaError } from '../../server/ai/ollama'
import { serverAlive } from '../../server/ai/service'

const calls = (...o: string[]) => o.map(outcome => ({ outcome }))

describe('état du serveur IA d’après le journal des appels', () => {
  it('fermé, lent ou ouvert', () => {
    expect(serverStateFromCalls([])).toBe('closed')
    expect(serverStateFromCalls(calls('ok', 'error', 'error', 'error'))).toBe('closed')
    expect(serverStateFromCalls(calls('timeout', 'timeout', 'timeout', 'timeout'))).toBe('slow')
    expect(serverStateFromCalls(calls('timeout', 'ok', 'error'))).toBe('slow')
    expect(serverStateFromCalls(calls('error', 'error', 'error'))).toBe('open')
    expect(serverStateFromCalls(calls('error', 'timeout', 'error', 'error', 'ok'))).toBe('open')
    expect(serverStateFromCalls(calls('circuit-open', 'error', 'timeout'))).toBe('open')
    expect(serverStateFromCalls(calls('invalid-output', 'timeout'))).toBe('closed')
    expect(circuitOpenFromCalls(calls('timeout', 'timeout', 'timeout'))).toBe(false)
    expect(circuitOpenFromCalls(calls('circuit-open'))).toBe(true)
    // « Lent » ne reste pas figé : un délai dépassé ancien ne compte plus.
    const now = Date.parse('2026-12-03T12:00:00Z')
    expect(serverStateFromCalls([{ outcome: 'timeout', at: new Date(now - SLOW_STATE_MS - 1000) }], now)).toBe('closed')
    expect(serverStateFromCalls([{ outcome: 'timeout', at: new Date(now - 60_000) }], now)).toBe('slow')
  })

  it('délai dépassé : le serveur répond-il encore ?', async () => {
    const up = { version: async () => '0.12.3' }
    const down = {
      version: async (): Promise<string> => {
        throw new OllamaError('network', 'refused')
      },
    }
    expect(await serverAlive(up, new OllamaError('timeout', 'no data'))).toBe(true)
    expect(await serverAlive(down, new OllamaError('timeout', 'no data'))).toBe(false)
    // Autre panne qu'un délai : jamais « lent ».
    expect(await serverAlive(up, new OllamaError('http', 'HTTP 503', 503))).toBe(false)
    expect(await serverAlive(up, new Error('x'))).toBe(false)
  })
})
