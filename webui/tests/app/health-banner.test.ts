// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Bandeau de santé globale du tableau de bord : état, score, trois raisons
// principales avec leur lien, autres raisons dépliables, échec de lecture.

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount } from '@vue/test-utils'
import { apiFail, bodyText, callsTo, clearBody, click, mountIn, resetApi, route, setLocale, settle, setUser } from './helpers'
import HealthBanner from '~/components/dashboard/HealthBanner.vue'

enableAutoUnmount(afterEach)
beforeEach(async () => {
  await setLocale('fr')
  setUser('viewer')
})
afterEach(() => {
  resetApi()
  clearBody()
})
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel)
const reason = (code: string, level: 'warning' | 'critical', params: Record<string, unknown>, to: string) => ({ code, level, weight: 10, params, to })

describe('bandeau de santé', () => {
  it('critique : score, trois raisons avec lien, les autres dépliables', async () => {
    route('GET', '/api/dashboard/health', () => ({
      level: 'critical', score: 32, generated_at: '2026-12-04T10:00:00Z',
      checks: ['appliance', 'services', 'disks', 'tls', 'selftest', 'malicious', 'secrets', 'findings', 'gates', 'backups'],
      reasons: [
        reason('secrets', 'critical', { count: 2 }, '/findings?secret=true'),
        reason('services-failed', 'critical', { count: 1, names: 'postgresql' }, '/'),
        reason('critical-findings', 'critical', { count: 4 }, '/findings?severity=critical'),
        reason('gates-failed', 'warning', { count: 2, total: 5 }, '/scans'),
        reason('backup-old', 'warning', { days: 3 }, '/backups'),
      ],
    }))
    await mountIn(HealthBanner)
    await settle()
    expect(q('[data-testid="health-banner"]')!.dataset.level).toBe('critical')
    expect(q('[data-testid="health-score"]')!.textContent).toBe('32')
    expect(q('[data-testid="health-level"]')!.textContent).toContain('Critique')
    expect(bodyText()).toContain('5 point(s) à traiter sur 10 contrôles')
    const top = [...document.body.querySelectorAll<HTMLAnchorElement>('[data-testid="health-reasons"] a')]
    expect(top.map(a => a.textContent?.trim())).toEqual(['2 secret(s) à révoquer', '1 service(s) en échec : postgresql', '4 résultat(s) critique(s) ouvert(s)'])
    expect(top[0]!.getAttribute('href')).toBe('/findings?secret=true')
    expect(bodyText()).not.toContain('refusé(s) par leur quality gate')
    await click(q('[data-testid="health-more"]')!)
    expect(bodyText()).toContain('2 projet(s) sur 5 refusé(s) par leur quality gate')
    expect(bodyText()).toContain('Dernière sauvegarde réussie il y a 3 jours')
  })

  it('bonne : aucun point, texte rassurant', async () => {
    route('GET', '/api/dashboard/health', () => ({ level: 'good', score: 100, reasons: [], checks: ['appliance', 'backups'], generated_at: '2026-12-04T10:00:00Z' }))
    await mountIn(HealthBanner)
    await settle()
    expect(q('[data-testid="health-level"]')!.textContent).toContain('Bonne')
    expect(bodyText()).toContain('2 contrôles, aucun point à traiter')
    expect(q('[data-testid="health-more"]')).toBeNull()
  })

  it('lecture impossible : message neutre, relu sur demande', async () => {
    route('GET', '/api/dashboard/health', () => apiFail(500, 'E_INTERNAL'))
    const w = await mountIn(HealthBanner)
    await settle()
    expect(q('[data-testid="health-failed"]')).not.toBeNull()
    const before = callsTo('GET', '/api/dashboard/health').length
    await (w.vm as unknown as { load: () => Promise<void> }).load()
    expect(callsTo('GET', '/api/dashboard/health').length).toBeGreaterThan(before)
  })

  it('échec après un succès : état gardé mais marqué périmé', async () => {
    let fail = false
    route('GET', '/api/dashboard/health', () => (fail ? apiFail(500, 'E_INTERNAL') : { level: 'good', score: 100, reasons: [], checks: ['appliance'], generated_at: '2026-12-04T10:00:00Z' }))
    const w = await mountIn(HealthBanner)
    await settle()
    expect(q('[data-testid="health-stale"]')).toBeNull()
    fail = true
    await (w.vm as unknown as { load: () => Promise<void> }).load()
    await settle()
    expect(q('[data-testid="health-score"]')!.textContent).toBe('100')
    expect(q('[data-testid="health-stale"]')!.textContent).toContain('Actualisation impossible')
  })
})
