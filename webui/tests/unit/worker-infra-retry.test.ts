// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.10 : relance d'une analyse entière (G12) seulement pour une erreur
// d'infrastructure qui compte ; un module d'IA « skipped » (§ 3.5) ne relance
// plus une analyse dont tous les autres modules ont fini.

import { describe, expect, it } from 'vitest'
import { infraErrorOf } from '../../server/scans/infra'
import type { ScanResult } from '../../server/scans/contract'

type Mod = ScanResult['modules'][number]
const mod = (id: string, over: Partial<Mod>): Mod => ({ id, status: 'ok', outputs: {}, log: null, ...over } as Mod)
const result = (modules: Mod[], error: ScanResult['error'] = null): ScanResult =>
  ({ status: 'ok', error, modules } as unknown as ScanResult)

describe('infraErrorOf', () => {
  it('ignore un module d’IA rendu « skipped » malgré une erreur de classe infra', () => {
    const r = result([
      mod('vulnhuntr', { status: 'skipped', ai_relay: true, error: { code: 'E_RELAY_SETUP', class: 'infra', message: 'AI module, outside the verdict: [Errno 17] File exists' } }),
      mod('gitleaks', {}),
      mod('scorecard', { status: 'error', error: { code: 'E_TOOL_EXIT', class: 'tool', message: 'exited with code 2' } }),
    ])
    expect(infraErrorOf(r)).toBeNull()
  })

  it('relance pour un module du verdict en erreur infra, en le nommant', () => {
    const r = result([
      mod('gitleaks', {}),
      mod('trivy', { status: 'error', error: { code: 'E_IMAGE_MISSING', class: 'infra', message: 'image missing' } }),
    ])
    expect(infraErrorOf(r)).toEqual({ code: 'E_IMAGE_MISSING', class: 'infra', message: 'trivy: image missing' })
  })

  it('un module d’IA en erreur (non « skipped ») compte encore', () => {
    const r = result([mod('fraim', { status: 'error', ai_relay: true, error: { code: 'E_X', class: 'infra', message: 'm' } })])
    expect(infraErrorOf(r)?.code).toBe('E_X')
  })

  it('l’erreur du runner lui-même passe en premier, telle quelle', () => {
    const e = { code: 'E_SOURCE_NETWORK', class: 'infra' as const, message: 'the forge cannot be reached' }
    expect(infraErrorOf(result([], e))).toEqual(e)
  })
})
