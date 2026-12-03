// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Guichet unique vers le serveur Ollama (gate.ts) : un seul appel à la fois,
// partagé par la file IA et le relais des modules K ; ordre par priorité puis
// par arrivée ; tryAcquire ne passe jamais devant un appel plus urgent.

import { describe, expect, it } from 'vitest'
import { GATE_PRIORITY_RELAY, OllamaGate } from '../../server/ai/gate'
import { PRIORITY } from '../../server/ai/service'

const tick = () => new Promise(r => setImmediate(r))

describe('guichet unique vers le serveur', () => {
  it('le relais passe après les demandes des personnes et avant les précalculs', () => {
    expect(GATE_PRIORITY_RELAY).toBeLessThan(PRIORITY.interactive)
    expect(GATE_PRIORITY_RELAY).toBeGreaterThan(PRIORITY.precompute)
  })

  it('un seul appel à la fois, servis par priorité puis par ordre d’arrivée', async () => {
    const gate = new OllamaGate()
    const order: string[] = []
    let running = 0
    let max = 0
    const job = (name: string, p: number) => gate.run(p, async () => {
      running++
      max = Math.max(max, running)
      order.push(name)
      await tick()
      running--
    }, name.startsWith('relay') ? 'relay' : 'queue')
    const all = [job('first', 10), job('relay-1', GATE_PRIORITY_RELAY), job('precompute', 10), job('person', 50), job('relay-2', GATE_PRIORITY_RELAY)]
    expect(gate.waiting('relay')).toBe(2)
    await Promise.all(all)
    expect(max).toBe(1)
    expect(order).toEqual(['first', 'person', 'relay-1', 'relay-2', 'precompute'])
    expect(gate.idle).toBe(true)
  })

  it('tryAcquire : refusé si occupé ou si un appel au moins aussi urgent attend', async () => {
    const gate = new OllamaGate()
    expect(gate.tryAcquire(10)).toBe(true)
    expect(gate.tryAcquire(90)).toBe(false)
    const waiting = gate.acquire(GATE_PRIORITY_RELAY, 'relay')
    gate.release()
    await waiting
    gate.release()
    expect(gate.idle).toBe(true)
    const held = gate.acquire(GATE_PRIORITY_RELAY, 'relay')
    await held
    const queued = gate.acquire(GATE_PRIORITY_RELAY, 'relay')
    gate.release()
    // Le relais en attente a reçu le guichet : une précalcul ne passe pas devant.
    expect(gate.tryAcquire(PRIORITY.precompute)).toBe(false)
    await queued
    gate.release()
    expect(gate.tryAcquire(PRIORITY.precompute)).toBe(true)
    gate.release()
  })
})
