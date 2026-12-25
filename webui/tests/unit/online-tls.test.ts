// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T8 (1.6.11) : relevé TLS et DNS. Les noms viennent du certificat ou du DNS de
// l'application testée : tout est revalidé, un inconnu reste un inconnu.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { daysLeft, dnsIssues, dnsPartial, parseDns, parseTls, type DnsReport } from '../../shared/online-tls'

const recorded = JSON.parse(readFileSync(new URL('../../../modules/sslyze/tests/recorded.sarif', import.meta.url), 'utf8')).runs[0].properties.scanoria.online.tls

describe('relevé TLS', () => {
  it('relevé du banc d\'essai lu en entier', () => {
    const r = parseTls(recorded)
    expect(r?.https && r.certificate).toMatchObject({ self_signed: true, name_ok: true, names: ['192.0.2.10'] })
    expect(r?.https && r.protocols.filter(p => p.accepted).map(p => p.name)).toEqual(['TLS 1.2', 'TLS 1.3'])
    expect(parseTls({ https: false })).toEqual({ https: false })
  })

  it('refusé s\'il est mal formé ; un « oui » flou devient inconnu ; caractères cachés retirés', () => {
    for (const v of [null, 5, [], {}, { https: true }, { ...recorded, certificate: { ...recorded.certificate, expires_at: 'demain' } }, { ...recorded, flaws: [{ id: 'autre', found: true }] }]) expect(parseTls(v)).toBeNull()
    const r = parseTls({ ...recorded, flaws: [{ id: 'robot', found: 'non' }], certificate: { ...recorded.certificate, subject: 'a\u202eb\n' } })
    expect(r).toMatchObject({ flaws: [{ id: 'robot', found: null }], certificate: { subject: 'ab' } })
  })

  it('jours restants', () => {
    const now = Date.parse('2027-01-01T00:00:00Z')
    expect(['2027-01-02T00:00:00Z', '2027-01-01T12:00:00Z', '2026-12-31T23:00:00Z'].map(d => daysLeft(d, now))).toEqual([1, 0, -1])
  })
})

describe('relevé DNS', () => {
  const dns = (over: object = {}) => parseDns({ literal: false, host: 'a.exemple.test', cname: [], ipv4: ['192.0.2.1'], ipv6: [], pinned: ['192.0.2.1'], caa: { at: 'exemple.test', issuers: [{ tag: 'issue', value: '' }] }, checked_at: 'x', ...over }) as DnsReport
  it('écarts ; une question sans réponse n\'en donne aucun', () => {
    expect(dnsIssues(dns())).toEqual([])
    expect(dnsIssues(dns({ ipv4: [] }))).toEqual(['no-address'])
    expect(dnsIssues(dns({ ipv4: [], cname: ['b.exemple.test'] }))).toEqual(['alias-broken'])
    expect(dnsIssues(dns({ ipv4: ['192.0.2.2'], ipv6: ['2001:db8::1'], caa: { at: null, issuers: [] } }))).toEqual(['address-changed', 'ipv6-untested', 'no-caa'])
    const mute = dns({ cname: null, ipv4: null, ipv6: null, caa: null, pinned: null })
    expect([dnsIssues(mute), dnsPartial(mute), dnsPartial(dns())]).toEqual([[], true, false])
    expect(dnsIssues(dns({ ipv4: [], ipv6: null, cname: ['b.exemple.test'] }))).toEqual([])
  })
  it('adresse IP, et réponse mal formée', () => {
    expect(parseDns({ literal: true, host: '192.0.2.1' })).toEqual({ literal: true })
    expect(dnsIssues({ literal: true })).toEqual([])
    for (const v of [null, {}, { literal: false }, 'x']) expect(parseDns(v)).toBeNull()
  })
})
