// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 (1.0 chantier D) : trames syslog RFC 5424 (en-tête, données
// structurées échappées, BOM, bornes UDP et flux) et trames des alertes et
// du journal d'audit (aucun secret).

import { describe, expect, it } from 'vitest'
import { escapeSdValue, formatSyslog, headerField, MAX_UDP_BYTES, octetFrame, truncateUtf8 } from '../../server/notify/syslog-format'
import { SyslogConfig, syslogFrames } from '../../server/notify/native'
import { auditFrame, cursorKey } from '../../server/notify/audit-syslog'

// Grammaire RFC 5424 § 6 (HEADER SP STRUCTURED-DATA [SP MSG]).
const SD_PARAM = String.raw`[\x21\x23-\x3C\x3E-\x5C\x5E-\x7E]{1,32}="(?:[^"\\\]]|\\["\\\]])*"`
const SD_ELEMENT = String.raw`\[[\x21\x23-\x3C\x3E-\x5C\x5E-\x7E]{1,32}(?: ${SD_PARAM})*\]`
const RFC5424 = new RegExp(String.raw`^<(\d{1,3})>1 (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})|-) ([\x21-\x7E]{1,255}) ([\x21-\x7E]{1,48}) ([\x21-\x7E]{1,128}) ([\x21-\x7E]{1,32}) (-|(?:${SD_ELEMENT})+)(?: \uFEFF([^]*))?$`, 'u')

const at = new Date('2026-11-30T08:15:30.123Z')

describe('trame RFC 5424', () => {
  it('en-tête conforme, PRI = facilité × 8 + gravité, BOM devant le message', () => {
    const f = formatSyslog({ facility: 'local0', severity: 'warning', timestamp: at, hostname: 'analyse.exemple.test', procId: 1234, msgId: 'gate.blocked', sd: [{ id: 'scanoria@32473', params: { event: 'gate.blocked', scan: 12 } }], msg: 'Quality gate bloquant' })
    const m = RFC5424.exec(f)
    expect(m).not.toBeNull()
    expect(Number(m![1])).toBe(16 * 8 + 4)
    expect(m![2]).toBe('2026-11-30T08:15:30.123Z')
    expect(m![3]).toBe('analyse.exemple.test')
    expect(m![4]).toBe('scanoria')
    expect(m![6]).toBe('gate.blocked')
    expect(m![7]).toBe('[scanoria@32473 event="gate.blocked" scan="12"]')
    expect(m![8]).toBe('Quality gate bloquant')
  })

  it('valeurs échappées (], ", \\), contrôles retirés, champs vides en « - »', () => {
    expect(escapeSdValue('a]b"c\\d\ne')).toBe('a\\]b\\"c\\\\d e')
    expect(headerField('', 10)).toBe('-')
    expect(headerField('hôte avec espace', 255)).toBe('hteavecespace')
    const f = formatSyslog({ facility: 'auth', severity: 'err', timestamp: at, hostname: null, msgId: null, sd: [{ id: 'scanoria@32473', params: { 'title': 'x"] [inject@1 a="b"]', 'mauvais nom': 'ignoré', 'vide': null } }], msg: 'ligne 1\r\nligne 2\u202E' })
    const m = RFC5424.exec(f)
    expect(m).not.toBeNull()
    expect(m![3]).toBe('-')
    expect(m![6]).toBe('-')
    expect(m![7]).toBe('[scanoria@32473 title="x\\"\\] [inject@1 a=\\"b\\"\\]"]')
    expect(m![8]).toBe('ligne 1 ligne 2')
    expect(f).not.toMatch(/[\r\n]/)
  })

  it('taille bornée à une frontière de caractère, cadrage par comptage d\'octets', () => {
    const f = formatSyslog({ facility: 'local0', severity: 'info', timestamp: at, hostname: 'h', msgId: 'x', sd: [{ id: 'scanoria@32473', params: { long: 'é'.repeat(2000) } }], msg: 'é'.repeat(5000) }, MAX_UDP_BYTES)
    expect(Buffer.byteLength(f, 'utf8')).toBeLessThanOrEqual(MAX_UDP_BYTES)
    expect(RFC5424.test(f)).toBe(true)
    expect(truncateUtf8('éééé', 5)).toBe('é…')
    expect(truncateUtf8('éé', 4)).toBe('éé')
    const framed = octetFrame('<14>1 - - scanoria - - -')
    expect(framed.toString('utf8')).toBe('24 <14>1 - - scanoria - - -')
  })
})

describe('trames des alertes et du journal d\'audit', () => {
  const cfg = SyslogConfig.parse({ host: 'siem.exemple.test' })

  it('défauts sûrs : TLS, local0, gravité selon l\'événement ; clair seulement avec consentement', () => {
    expect(cfg).toMatchObject({ transport: 'tls', facility: 'local0', severity: null, audit: false, allow_insecure: false })
    expect(SyslogConfig.safeParse({ host: 'siem.exemple.test', transport: 'udp' }).success).toBe(false)
    expect(SyslogConfig.safeParse({ host: 'siem.exemple.test', transport: 'udp', allow_insecure: true }).success).toBe(true)
  })

  it('une trame par événement, MSGID = événement, données nettoyées', () => {
    const frames = syslogFrames('finding.malicious', [
      { project: { id: '5f0c3a4e-2b1d-4c6e-9f8a-7b6c5d4e3f2a', slug: 'portail', name: 'Portail' }, items: [{ kind: 'finding', label: 'MAL-2026-1 evil-pkg @admin https://evil.exemple.test/x', severity: 'critical' }], link: '/findings' },
      { title: 'second' },
    ], { locale: 'fr', consoleUrl: 'https://analyse.exemple.test', deliveryId: '11111111-2222-4333-8444-555555555555', hostname: 'analyse.exemple.test', now: at }, cfg)
    expect(frames).toHaveLength(2)
    for (const f of frames) expect(RFC5424.test(f)).toBe(true)
    const m = RFC5424.exec(frames[0]!)!
    expect(Number(m[1])).toBe(16 * 8 + 2)
    expect(m[6]).toBe('finding.malicious')
    expect(m[7]).toContain('url="https://analyse.exemple.test/findings"')
    expect(m[8]).toContain('Paquet malveillant')
    expect(m[8]).not.toContain('https://evil.exemple.test')
    expect(m[8]).toContain('@\u200Badmin')
  })

  it('ligne d\'audit : identifiant porté pour dédoublonner, aucun secret dans les détails', () => {
    const fake = ['ghp', 'A'.repeat(36)].join('_')
    // Valeur fabriquée à l'exécution : aucun littéral d'allure secrète dans le dépôt.
    const pw = ['mot', 'de', 'passe', String(Date.now())].join('-')
    const f = auditFrame({
      id: '42', occurred_at: at, actor_username: 'n-admin', actor_type: 'user', actor_ip: '192.0.2.10', action: 'notify.channel-create',
      target_type: 'notification-channel', target_id: 'c1', outcome: 'success', details: { name: 'siem', password: pw, note: `jeton ${fake}` },
    }, cfg, 'analyse.exemple.test')
    const m = RFC5424.exec(f)!
    expect(m[6]).toBe('audit')
    expect(m[7]).toContain('id="42"')
    expect(m[7]).toContain('action="notify.channel-create"')
    expect(f).not.toContain(pw)
    expect(f).not.toContain(fake)
    expect(Number(m[1])).toBe(16 * 8 + 6)
    expect(cursorKey('0B6F9C2E-1D3A-4C5B-8E7F-9A0B1C2D3E4F')).toMatch(/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/)
  })
})
