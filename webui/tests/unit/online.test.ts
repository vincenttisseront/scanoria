// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T1 (1.6.0) : accès à une application en ligne, lu dans la sortie d'un module
// DAST. Un état inconnu n'est jamais lu comme « atteinte », et un test refusé
// porte sa raison au lieu d'une exécution en échec sans explication.

import { describe, expect, it } from 'vitest'
import { ACCESS_REASONS, ACCESS_STATES, accessConclusive, accessReasonText, parseAccess, worstAccess } from '../../shared/online'
import { parseSarif } from '../../server/findings/parse'
import { outputErrorReason } from '../../shared/output-error'

const doc = (access: unknown, ok = true) => ({
  version: '2.1.0',
  runs: [{ tool: { driver: { name: 'Nuclei', rules: [] } }, results: [], invocations: [{ executionSuccessful: ok }], properties: { scanoria: { wrapper: '1.1.0', truncated: false, access } } }],
})
const ctx = { moduleId: 'nuclei', moduleCategories: ['dast'] }

describe('accès à une application en ligne', () => {
  it('lecture fermée : état inconnu refusé, nombres et raisons hors liste ignorés', () => {
    expect(parseAccess(null)).toBeNull()
    expect(parseAccess([])).toBeNull()
    expect(parseAccess({ state: 'parfait' })).toBeNull()
    expect(parseAccess({ state: 'blocked', reason: '<b>x</b>', rate: '15', probes: -1, last_status: 1000, tested: 1.5, pace: 'folle' })).toEqual({
      state: 'blocked', reason: null, pace: null, rate: null, slowdowns: null, probes: null, refused: null,
      baseline_ms: null, during_ms: null, last_status: null, tested: null, planned: null, session: null, account: null,
    })
    expect(parseAccess({ state: 'reached', reason: null, pace: 'production', rate: 25, probes: 12, last_status: 200 })).toMatchObject({ state: 'reached', pace: 'production', rate: 25, probes: 12, last_status: 200 })
  })

  it('pire état retenu ; bloqué, arrêté et injoignable ne sont pas concluants', () => {
    expect(worstAccess([])).toBeNull()
    expect(worstAccess(['reached', 'blocked', 'filtered'])).toBe('blocked')
    expect(ACCESS_STATES.filter(s => !accessConclusive(s))).toEqual(['blocked', 'degraded', 'unreachable', 'login-failed'])
  })

  it('chaque raison a son texte dans les deux langues ; une raison inconnue le dit', () => {
    for (const r of ACCESS_REASONS) expect(accessReasonText(r, 'fr')).not.toBe(accessReasonText(r, 'en'))
    expect(accessReasonText('autre', 'fr')).toBe('raison inconnue')
    expect(accessReasonText(undefined, 'en')).toBe('unknown reason')
  })

  it('test bloqué : raison précise à la place de « exécution en échec »', () => {
    const out = parseSarif(doc({ state: 'blocked', reason: 'challenge' }, false), ctx)
    expect(out.issues).toEqual([{ code: 'target-blocked', detail: 'challenge' }])
    expect(out.access?.state).toBe('blocked')
    expect(parseSarif(doc({ state: 'degraded', reason: null }, false), ctx).issues).toEqual([{ code: 'target-degraded' }])
  })

  it('test concluant : aucun incident ; une exécution en échec le reste', () => {
    expect(parseSarif(doc({ state: 'filtered', reason: 'challenge' }), ctx)).toMatchObject({ issues: [], access: { state: 'filtered' } })
    expect(parseSarif(doc({ state: 'reached' }, false), ctx).issues.map(i => i.code)).toEqual(['tool-error'])
    // Un état inventé ne masque pas l'échec de l'exécution.
    expect(parseSarif(doc({ state: 'parfait' }, false), ctx)).toMatchObject({ issues: [{ code: 'tool-error' }] })
  })

  it('résultats externes : l\'accès déclaré est ignoré', () => {
    const out = parseSarif(doc({ state: 'reached' }), { ...ctx, external: true })
    expect(out.access).toBeUndefined()
  })

  it('texte affiché sur l\'analyse', () => {
    expect(outputErrorReason({ code: 'target-blocked', detail: 'throttled' }, 'fr')).toBe('application non testée : l\'application limite le nombre de requêtes (429)')
    expect(outputErrorReason({ code: 'target-degraded', detail: 'slow' }, 'en')).toContain('test stopped so as not to disturb the application: response time')
    expect(outputErrorReason({ code: 'target-unreachable' }, 'fr')).toContain('injoignable')
    expect(outputErrorReason({ code: 'target-login-failed', detail: 'captcha' }, 'fr')).toContain('un captcha protège la connexion')
    expect(parseAccess({ state: 'reached', session: { during: true, checks: 3, autre: 'x' } })?.session).toEqual({ during: true, checks: 3 })
  })
})
