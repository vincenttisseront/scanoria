// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 (1.0 chantier D) : format texte Prometheus 0.0.4, jetons de portée
// metrics (forme, empreinte) et appartenance aux réseaux d'administration.

import { describe, expect, it } from 'vitest'
import { CONTENT_TYPE, escapeHelp, escapeLabelValue, formatValue, renderMetrics } from '../../server/metrics/format'
import { generateToken, inNetworks } from '../../server/metrics/tokens'

describe('format Prometheus 0.0.4', () => {
  it('écrit HELP, TYPE puis les échantillons, une famille vide étant omise', () => {
    const body = renderMetrics([
      { name: 'scanoria_up', help: 'The console answers', type: 'gauge', samples: [{ value: 1 }] },
      { name: 'scanoria_empty', help: 'Nothing', type: 'gauge', samples: [] },
      { name: 'scanoria_scans', help: 'Scans', type: 'gauge', samples: [{ labels: { status: 'queued' }, value: 2 }, { labels: { status: 'running' }, value: 0 }] },
    ])
    expect(body).toBe([
      '# HELP scanoria_up The console answers', '# TYPE scanoria_up gauge', 'scanoria_up 1',
      '# HELP scanoria_scans Scans', '# TYPE scanoria_scans gauge', 'scanoria_scans{status="queued"} 2', 'scanoria_scans{status="running"} 0', '',
    ].join('\n'))
    expect(CONTENT_TYPE).toBe('text/plain; version=0.0.4; charset=utf-8')
  })

  it('échappe HELP et les valeurs d\'étiquettes, écrit les valeurs non finies', () => {
    expect(escapeHelp('a\\b\nc')).toBe('a\\\\b\\nc')
    expect(escapeLabelValue('x"y\\z\nw')).toBe('x\\"y\\\\z\\nw')
    expect([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0.5].map(formatValue)).toEqual(['NaN', '+Inf', '-Inf', '0.5'])
    const body = renderMetrics([{ name: 'scanoria_x', help: 'h', type: 'gauge', samples: [{ labels: { module: 'a"}\n' }, value: 1 }] }])
    expect(body).toContain('scanoria_x{module="a\\"}\\n"} 1')
    expect(body.split('\n').filter(Boolean)).toHaveLength(3)
  })

  it('refuse un nom hors préfixe, une étiquette invalide ou réservée, un doublon ; ignore une série répétée', () => {
    expect(() => renderMetrics([{ name: 'up', help: 'h', type: 'gauge', samples: [{ value: 1 }] }])).toThrow()
    expect(() => renderMetrics([{ name: 'scanoria_a', help: 'h', type: 'gauge', samples: [{ labels: { 'bad-name': 'x' }, value: 1 }] }])).toThrow()
    expect(() => renderMetrics([{ name: 'scanoria_a', help: 'h', type: 'gauge', samples: [{ labels: { __name__: 'x' }, value: 1 }] }])).toThrow()
    expect(() => renderMetrics([{ name: 'scanoria_a', help: 'h', type: 'gauge', samples: [] }, { name: 'scanoria_a', help: 'h', type: 'gauge', samples: [] }])).toThrow()
    const body = renderMetrics([{ name: 'scanoria_a', help: 'h', type: 'counter', samples: [{ value: 1 }, { value: 2 }] }])
    expect(body).toBe('# HELP scanoria_a h\n# TYPE scanoria_a counter\nscanoria_a 1\n')
  })
})

describe('jetons et réseaux', () => {
  it('jeton scm_ de 40 caractères alphanumériques, jamais deux fois le même', () => {
    const a = generateToken()
    expect(a).toMatch(/^scm_[A-Za-z0-9]{40}$/)
    expect(generateToken()).not.toBe(a)
  })

  it('adresse dans un réseau IPv4 ou IPv6 déclaré, forme mappée comprise', () => {
    const nets = ['192.0.2.0/24', '2001:db8::/32', '198.51.100.7']
    expect(inNetworks('192.0.2.10', nets)).toBe(true)
    expect(inNetworks('::ffff:192.0.2.10', nets)).toBe(true)
    expect(inNetworks('198.51.100.7', nets)).toBe(true)
    expect(inNetworks('198.51.100.8', nets)).toBe(false)
    expect(inNetworks('2001:db8::1', nets)).toBe(true)
    expect(inNetworks('203.0.113.1', nets)).toBe(false)
  })

  it('aucun réseau, réseau « tout le monde », entrées invalides : jamais d\'accès', () => {
    expect(inNetworks('192.0.2.10', [])).toBe(false)
    expect(inNetworks('192.0.2.10', ['0.0.0.0/0'])).toBe(false)
    expect(inNetworks('2001:db8::1', ['::/0'])).toBe(false)
    expect(inNetworks('192.0.2.10', ['n\'importe quoi', '192.0.2.0/99'])).toBe(false)
    expect(inNetworks(undefined, ['192.0.2.0/24'])).toBe(false)
    expect(inNetworks('pas-une-adresse', ['192.0.2.0/24'])).toBe(false)
  })
})
