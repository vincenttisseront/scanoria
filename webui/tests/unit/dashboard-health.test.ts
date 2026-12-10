// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Santé globale du tableau de bord : état, score et raisons classées.

import { describe, expect, it } from 'vitest'
import { computeHealth, type HealthInput } from '../../server/dashboard/health'

const NOW = Date.parse('2026-12-04T10:00:00Z')
const DAY = 86_400_000
const iso = (ms: number) => new Date(ms).toISOString()

function input(over: Partial<HealthInput> = {}, state: Record<string, unknown> = {}): HealthInput {
  return {
    now: NOW,
    published: {
      available: true,
      state: {
        version: 1,
        services: { 'nginx.service': 'active', 'scanoria-console.service': 'active' },
        disks: [{ mount: '/', size_mb: 40960, avail_mb: 20480 }],
        tls: { not_after: iso(NOW + 200 * DAY) },
        selftest: { status: 'pass' },
        ...state,
      },
    },
    modules: { available: true, operations: [], modules: [{ id: 'trivy', version: '1', type: 'scanner', status: 'healthy', enabled: true, installed_at: null }] as never, feeds: [{ id: 'trivy-db', updated_at: iso(NOW), size_mb: 1, status: 'ok' }] },
    findings: { critical: 0, high: 0, secrets: 0, malicious: 0 },
    verdicts: { failed: 0, inconclusive: 0, projects: 3 },
    backup: { last_success_at: iso(NOW - 3600_000), destinations: 1 },
    ...over,
  }
}

describe('santé globale', () => {
  it('tout va bien : état bon, score 100, tous les contrôles listés', () => {
    const r = computeHealth(input())
    expect(r.level).toBe('good')
    expect(r.score).toBe(100)
    expect(r.reasons).toEqual([])
    expect(r.checks).toEqual(['appliance', 'services', 'disks', 'tls', 'selftest', 'malicious', 'secrets', 'findings', 'gates', 'feeds', 'modules', 'backups'])
    expect(r.generated_at).toBe('2026-12-04T10:00:00.000Z')
  })

  it('à surveiller : raisons non critiques, score entre 50 et 79, classées par poids', () => {
    const r = computeHealth(input({
      findings: { critical: 0, high: 12, secrets: 0, malicious: 0 },
      verdicts: { failed: 2, inconclusive: 1, projects: 5 },
      backup: { last_success_at: iso(NOW - 3 * DAY), destinations: 1 },
    }, { tls: { not_after: iso(NOW + 10 * DAY) }, selftest: { status: 'warn' }, disks: [{ mount: '/', size_mb: 100, avail_mb: 15 }, { mount: '/var', size_mb: 100, avail_mb: 50 }] }))
    expect(r.level).toBe('warning')
    expect(r.score).toBeGreaterThanOrEqual(50)
    expect(r.score).toBeLessThanOrEqual(79)
    expect(r.reasons.map(x => x.code)).toEqual(['gates-failed', 'backup-old', 'disk-low', 'tls-expiring', 'high-findings', 'gates-inconclusive', 'selftest-warn'])
    expect(r.reasons.find(x => x.code === 'disk-low')!.params).toEqual({ mount: '/', pct: 15 })
    expect(r.reasons.find(x => x.code === 'tls-expiring')!.params).toEqual({ days: 10 })
    expect(r.reasons.find(x => x.code === 'gates-failed')).toMatchObject({ params: { count: 2, total: 5 }, to: '/scans' })
    expect(r.reasons.find(x => x.code === 'backup-old')!.params).toEqual({ days: 3 })
  })

  it('critique : paquet malveillant et secrets en tête, score sous 50', () => {
    const r = computeHealth(input({ findings: { critical: 4, high: 0, secrets: 2, malicious: 1 } }, { services: { 'nginx.service': 'active', 'postgresql.service': 'failed', 'bad name': 'failed' } }))
    expect(r.level).toBe('critical')
    expect(r.score).toBeLessThan(50)
    expect(r.reasons.slice(0, 3).map(x => x.code)).toEqual(['malicious', 'services-failed', 'secrets'])
    expect(r.reasons.find(x => x.code === 'services-failed')!.params).toEqual({ count: 1, names: 'postgresql' })
    expect(r.reasons.find(x => x.code === 'critical-findings')).toMatchObject({ weight: 19, to: '/findings?severity=critical' })
    expect(r.reasons[0]!.to).toBe('/findings?malicious=true')
  })

  it('état du service root indisponible : critique, contrôles de l’appliance non comptés', () => {
    const r = computeHealth(input({ published: { available: false, reason: 'stale', state: null } }))
    expect(r.level).toBe('critical')
    expect(r.reasons[0]!.code).toBe('state-unavailable')
    expect(r.checks).not.toContain('disks')
  })

  it('disque presque plein, certificat expiré, auto-test en échec', () => {
    const r = computeHealth(input({}, { disks: [{ mount: '/', size_mb: 100, avail_mb: 5 }, { mount: '../x', size_mb: 1, avail_mb: 0 }], tls: { not_after: iso(NOW - DAY) }, selftest: { status: 'fail' } }))
    expect(r.reasons.map(x => x.code)).toEqual(['tls-expired', 'disk-low', 'selftest-fail'])
    expect(r.reasons.find(x => x.code === 'disk-low')).toMatchObject({ level: 'critical', params: { mount: '/', pct: 5 } })
  })

  it('bases et modules en défaut, noms bornés à trois ; aucune sauvegarde ; aucun projet analysé', () => {
    const r = computeHealth(input({
      modules: {
        available: true, operations: [],
        modules: [
          { id: 'sonarqube', status: 'failed', enabled: true }, { id: 'trivy', status: 'healthy', enabled: true }, { id: 'zap', status: 'failed', enabled: false },
        ] as never,
        feeds: ['a-db', 'b-db', 'c-db', 'd-db'].map(id => ({ id, updated_at: null, size_mb: null, status: 'stale' as const })),
      },
      verdicts: { failed: 0, inconclusive: 0, projects: 0 },
      backup: { last_success_at: null, destinations: 0 },
    }))
    expect(r.reasons.find(x => x.code === 'feeds-stale')!.params).toEqual({ count: 4, names: 'a-db, b-db, c-db…' })
    expect(r.reasons.find(x => x.code === 'modules-unhealthy')!.params).toEqual({ count: 1, names: 'sonarqube' })
    expect(r.reasons.some(x => x.code === 'backup-none')).toBe(true)
    expect(r.checks).not.toContain('gates')
  })

  it('sans état des modules : bases et modules non comptés ; score jamais négatif', () => {
    const r = computeHealth(input({ modules: null, findings: { critical: 50, high: 400, secrets: 9, malicious: 3 }, backup: { last_success_at: null, destinations: 0 } }, { tls: { not_after: iso(NOW - DAY) } }))
    expect(r.checks).not.toContain('feeds')
    expect(r.reasons.find(x => x.code === 'modules-state-unavailable')).toMatchObject({ level: 'warning', to: '/catalog' })
    expect(r.score).toBe(0)
  })

  it('appliance sauvegardée en externe (VM) sans destination : aucun avertissement de sauvegarde', () => {
    const r = computeHealth(input({ backup: { last_success_at: null, destinations: 0, external: true } }))
    expect(r.reasons.filter(x => x.code.startsWith('backup-'))).toEqual([])
    expect(r.checks).toContain('backups')
    // Une destination déclarée reste surveillée, même avec la case cochée.
    const d = computeHealth(input({ backup: { last_success_at: null, destinations: 1, external: true } }))
    expect(d.reasons.some(x => x.code === 'backup-never')).toBe(true)
  })

  it('ignore un disque mal formé ; une destination sans sauvegarde réussie', () => {
    const r = computeHealth(input({ backup: { last_success_at: null, destinations: 1 } }, { disks: [null, { mount: '/', size_mb: 100, avail_mb: 5 }] }))
    expect(r.reasons.find(x => x.code === 'disk-low')).toMatchObject({ level: 'critical', to: '/system', params: { mount: '/', pct: 5 } })
    expect(r.reasons.some(x => x.code === 'backup-never')).toBe(true)
    expect(r.reasons.some(x => x.code === 'backup-none')).toBe(false)
  })
})
