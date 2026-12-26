// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.14 (Q10) : preuve croisée dans la liste et sur la fiche d'un résultat.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import type { Proof } from '#shared/proofs'
import FindingsProofs from '~/components/findings/Proofs.vue'
import { bodyText, clearBody, mountIn, setLocale } from './helpers'

enableAutoUnmount(afterEach)
beforeEach(() => setLocale('fr'))
afterEach(clearBody)

const proof: Proof = {
  level: 'proven', basis: 'route', route: { method: 'GET', path: '/search', file: 'app.js', line: 10 },
  code: { id: 'c1', title: 'Injection SQL', severity: 'high', tool: 'opengrep', path: 'app.js', start_line: 14 },
  online: { id: 'o1', title: 'SQL Injection', severity: 'high', tool: 'zap', path: 'search', start_line: null, endpoint: { method: 'GET', path: '/search', param: 'q', observed: true }, application: { id: 't1', name: 'portail' }, seen_at: '2026-12-25T10:00:00Z' },
}
const href = () => document.querySelector('[data-testid="proofs"] a')?.getAttribute('href')

describe('preuve croisée', () => {
  it('depuis le code, montre le constat en ligne', async () => {
    await mountIn(FindingsProofs, { props: { proofs: [proof], findingId: 'c1' } })
    expect(bodyText()).toContain('Constaté aussi sur l’application en ligne')
    expect(bodyText()).toContain('GET /search · champ q · portail · zap')
    expect(href()).toBe('/findings?finding=o1')
  })
  it('depuis l’application, montre le code en cause', async () => {
    await mountIn(FindingsProofs, { props: { proofs: [{ ...proof, level: 'probable', basis: 'cve', online: { ...proof.online, endpoint: null, application: null } }], findingId: 'o1' } })
    expect(bodyText()).toContain('Code en cause')
    expect(bodyText()).toContain('app.js:14')
    expect(bodyText()).toContain('probable en ligne')
    expect(href()).toBe('/findings?finding=c1')
  })
  it('pastille de la liste, et rien sans lien', async () => {
    await mountIn(FindingsProofs, { props: { level: 'proven' } })
    expect(document.querySelector('[data-testid="proof-badge"]')?.textContent).toContain('prouvé en ligne')
    clearBody()
    await mountIn(FindingsProofs, { props: { proofs: [], findingId: 'c1' } })
    expect(document.querySelector('[data-testid="proofs"]')).toBeNull()
  })
})
