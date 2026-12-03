// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Arrêt de scanoria-ai : la boucle est arrêtée aussitôt, et le service sort de
// lui-même après le délai de grâce même si un appel au serveur est en cours
// (systemd le tuait au bout de 90 s). Version du lot validée.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { bundleVersion, installShutdown, SHUTDOWN_GRACE_MS } from '../../server/ai/shutdown'

describe('arrêt du service scanoria-ai', () => {
  beforeEach(() => void vi.useFakeTimers())
  afterEach(() => void vi.useRealTimers())

  function fakeProcess() {
    const handlers = new Map<string, () => void>()
    return { handlers, exit: vi.fn(), on: (sig: string, h: () => void) => handlers.set(sig, h) }
  }

  it('SIGTERM : boucle arrêtée, puis sortie 0 après le délai de grâce, base fermée', async () => {
    const proc = fakeProcess()
    const controller = new AbortController()
    const end = vi.fn(async () => {})
    const log = vi.fn()
    installShutdown(proc, controller, end, log)
    expect([...proc.handlers.keys()].sort()).toEqual(['SIGINT', 'SIGTERM'])
    proc.handlers.get('SIGTERM')!()
    expect(controller.signal.aborted).toBe(true)
    expect(proc.exit).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(SHUTDOWN_GRACE_MS)
    expect(log).toHaveBeenCalledOnce()
    expect(end).toHaveBeenCalledOnce()
    expect(proc.exit).toHaveBeenCalledWith(0)
  })

  it('fermeture de la base en échec : sortie quand même', async () => {
    const proc = fakeProcess()
    const end = async () => {
      throw new Error('already ended')
    }
    installShutdown(proc, new AbortController(), end, () => {}, 100)
    proc.handlers.get('SIGINT')!()
    await vi.advanceTimersByTimeAsync(100)
    expect(proc.exit).toHaveBeenCalledWith(0)
  })
})

describe('version du lot', () => {
  it('acceptée si elle a la forme d\'un numéro, null sinon', () => {
    expect(bundleVersion('1.1.9')).toBe('1.1.9')
    expect(bundleVersion('1.2.0-rc.1+abc')).toBe('1.2.0-rc.1+abc')
    for (const v of ['', null, undefined, 3, '1.1.9; rm -rf', 'x'.repeat(41)]) expect(bundleVersion(v)).toBeNull()
  })
})
