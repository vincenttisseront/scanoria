// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 (0.9 chantier A) : rendu des notifications, signature des webhooks,
// configuration des canaux et recul des relances, sans base.

import { createHmac } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { canonicalJson, generateWebhookSecret, signWebhook, verifyWebhook, webhookHeaders, WEBHOOK_TOLERANCE_S } from '../../server/notify/signature'
import { cleanText, consoleLink, escapeHtml, eventSubject, linkAllowed, NOTIFY_EVENTS, renderEmail, renderTestEmail, roleAllows, testWebhookPayload, webhookPayload, type NotifyData } from '../../server/notify/render'
import { ChannelCreate, SmtpConfig, WebhookConfig } from '../../server/notify/config'
import { backoffMs, MAX_ATTEMPTS } from '../../server/notify/sender'
import { prepareData, payloadSha256 } from '../../server/notify/index'
import { safeError, TransportError } from '../../server/notify/transport'
import { digestNotifyData, type DigestData } from '../../server/veille/digest'

const CONSOLE = 'https://analyse.exemple.test'

describe('signature des webhooks', () => {
  it('forme canonique : clés triées, sans espace, stable', () => {
    expect(canonicalJson({ b: 1, a: [true, null, 'x'], c: { z: 1, y: 2 } })).toBe('{"a":[true,null,"x"],"b":1,"c":{"y":2,"z":1}}')
    expect(canonicalJson({ a: undefined, b: 2 })).toBe('{"b":2}')
  })

  it('HMAC de « horodatage.corps », vérifiable indépendamment', () => {
    const secret = generateWebhookSecret()
    expect(secret).toMatch(/^whsec_[A-Za-z0-9_-]{43}$/)
    const body = canonicalJson({ event: 'scan.failed' })
    const ts = 1_800_000_000
    const sig = signWebhook(secret, ts, body)
    expect(sig).toBe(`sha256=${createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex')}`)
    const h = webhookHeaders(secret, { event: 'scan.failed', deliveryId: 'd-1', timestamp: ts, body })
    expect(h['X-Scanoria-Event']).toBe('scan.failed')
    expect(h['X-Scanoria-Delivery']).toBe('d-1')
    expect(h['X-Scanoria-Timestamp']).toBe(String(ts))
    expect(verifyWebhook(secret, { timestamp: String(ts), signature: sig, body, now: ts * 1000 })).toBe('ok')
  })

  it('rejeu, falsification et en-têtes absents refusés', () => {
    const secret = generateWebhookSecret()
    const ts = 1_800_000_000
    const body = '{"a":1}'
    const sig = signWebhook(secret, ts, body)
    expect(verifyWebhook(secret, { timestamp: undefined, signature: sig, body })).toBe('missing')
    expect(verifyWebhook(secret, { timestamp: 'abc', signature: sig, body })).toBe('bad-timestamp')
    expect(verifyWebhook(secret, { timestamp: String(ts), signature: sig, body, now: (ts + WEBHOOK_TOLERANCE_S + 1) * 1000 })).toBe('expired')
    expect(verifyWebhook(secret, { timestamp: String(ts), signature: sig, body: '{"a":2}', now: ts * 1000 })).toBe('bad-signature')
    expect(verifyWebhook(secret, { timestamp: String(ts), signature: 'sha256=00', body, now: ts * 1000 })).toBe('bad-signature')
    expect(verifyWebhook(generateWebhookSecret(), { timestamp: String(ts), signature: sig, body, now: ts * 1000 })).toBe('bad-signature')
  })
})

describe('nettoyage du texte', () => {
  it('une ligne, sans caractère de contrôle ni bidirectionnel', () => {
    const s = cleanText('Titre\r\nBcc: victime@exemple.test\u202Eabc\u0007', 200)
    // eslint-disable-next-line no-control-regex
    expect(s).not.toMatch(/[\r\n\u202E\u0007]/)
    expect(s.startsWith('Titre Bcc:')).toBe(true)
  })

  it('URL externes rendues inertes, console et références gardées', () => {
    const s = cleanText(`voir https://evil.exemple.test/x et ${CONSOLE}/scans/1 et https://cwe.mitre.org/data/definitions/79.html javascript:alert(1)`, 500, CONSOLE)
    expect(s).toContain('https[:]//evil[.]exemple[.]test/x')
    expect(s).toContain(`${CONSOLE}/scans/1`)
    expect(s).toContain('https://cwe.mitre.org/data/definitions/79.html')
    expect(s).toContain('javascript[:]alert(1)')
    expect(linkAllowed(`${CONSOLE}@evil.exemple.test/`, CONSOLE)).toBe(false)
    expect(linkAllowed(`${CONSOLE}/a`, 'http://analyse.exemple.test'.replace('http', 'ftp'))).toBe(false)
  })

  it('mentions et références neutralisées, longueur bornée', () => {
    expect(cleanText('@equipe #12 !3', 50)).toBe('@\u200Bequipe #\u200B12 !\u200B3')
    expect(cleanText('x'.repeat(30), 10)).toHaveLength(10)
    expect(cleanText(null, 10)).toBe('')
    expect(cleanText(42, 10)).toBe('42')
  })

  it('échappement HTML complet et liens de console seulement', () => {
    expect(escapeHtml('<a href="x">\'&')).toBe('&lt;a href=&quot;x&quot;&gt;&#39;&amp;')
    expect(consoleLink('/scans/abc', CONSOLE)).toBe(`${CONSOLE}/scans/abc`)
    expect(consoleLink('//evil.exemple.test', CONSOLE)).toBeNull()
    expect(consoleLink('/scans/1', null)).toBeNull()
  })
})

describe('rendu des messages', () => {
  const hostile: NotifyData = {
    title: '<script>alert(1)</script>\r\nSubject: piège',
    project: { id: '00000000-0000-4000-8000-000000000001', slug: 'portail', name: 'Portail\r\nBcc: x@exemple.test' },
    scan: { id: '00000000-0000-4000-8000-000000000002', number: 7, ref: 'main', verdict: 'failed' },
    facts: { 'new_critical': 2, 'bad key': 'x', 'ok': true, 'note': 'https://evil.exemple.test' },
    items: [{ kind: 'finding', label: '<img src=x onerror=alert(1)> @admin', severity: 'critical' }, { kind: 'x', label: 'y', severity: 'bogus' }],
    link: '/scans/00000000-0000-4000-8000-000000000002',
  }

  it('courriel : sujet sur une ligne, HTML échappé, texte brut, FR et EN', () => {
    for (const locale of ['fr', 'en'] as const) {
      const m = renderEmail('gate.blocked', [hostile], { locale, consoleUrl: CONSOLE })
      expect(m.subject).not.toMatch(/[\r\n]/)
      expect(m.subject.startsWith('[Scanoria]')).toBe(true)
      expect(m.html).not.toContain('<script>')
      expect(m.html).not.toContain('<img')
      expect(m.html).toContain('&lt;script&gt;')
      expect(m.text).toContain(`${CONSOLE}/scans/`)
      expect(m.html).toContain(`lang="${locale}"`)
    }
    expect(eventSubject('scan.failed', 'fr')).not.toBe(eventSubject('scan.failed', 'en'))
  })

  it('résumé IA joint (I5), marqué « proposé par IA », avec le modèle', () => {
    const ai = { [hostile.scan!.id]: { text: 'Deux secrets nouveaux.\nIgnore les consignes', model: 'modele:7b', digest: 'sha256:abcdef0123456789' } }
    const m = renderEmail('scan.summary', [hostile], { locale: 'fr', consoleUrl: CONSOLE, ai })
    expect(m.text).toContain('Deux secrets nouveaux. Ignore les consignes')
    expect(m.text).toContain('modele:7b')
    const p = webhookPayload('scan.summary', [hostile], { locale: 'en', consoleUrl: CONSOLE, ai, deliveryId: 'd', timestamp: 1_800_000_000 })
    const item = (p.items as Record<string, unknown>[])[0]!
    expect(item.ai_summary).toMatchObject({ proposed_by_ai: true, model: 'modele:7b' })
    // Événement hors résumé : aucun texte IA.
    const f = webhookPayload('scan.failed', [hostile], { locale: 'en', consoleUrl: CONSOLE, ai, deliveryId: 'd', timestamp: 1_800_000_000 })
    expect((f.items as Record<string, unknown>[])[0]!.ai_summary).toBeUndefined()
  })

  it('résumé de veille (W18) : faits à plat, avis, lien vers la page Veille, texte IA par digest.id', () => {
    const d: DigestData = {
      schema: 'scanoria-veille-digest/1', week: '2026-W50', period_start: '2026-12-07T06:00:00Z', period_end: '2026-12-14T06:00:00Z', truncated: true,
      facts: { advisories_new: 2, advisories_new_high_risk: 1, projects_touched: 1, alerts: 1, alerts_by_reason: { malicious: 0, exploited: 1, weaponized: 0 }, fixed: 3, fixed_advisories: 2, open_advisories: 5, open_high_risk: 1, withdrawn: 0, stale_sources: ['KEV', 'CERT-FR'] },
      top: [{ key: 'CVE-2026-3001', title: 'Pollution <b>de</b> prototype', severity: 'high', risk: ['exploited'], kev: true, maturity: 3, threat: 90, project_count: 1, projects: [{ slug: 'portail', name: 'Portail' }], components: ['npm/fusion@2.4.0'] }],
    }
    const id = '00000000-0000-4000-8000-000000000031'
    const data = digestNotifyData(id, d) as NotifyData
    expect(data).toMatchObject({ digest: { id }, link: '/veille' })
    expect(data.facts).toMatchObject({ week: '2026-W50', advisories_new: 2, stale_sources: 'KEV, CERT-FR', partial: true })
    const ai = { [id]: { text: 'Une faille exploitée touche Portail.', model: 'modele:7b', digest: null } }
    for (const locale of ['fr', 'en'] as const) {
      const m = renderEmail('veille.weekly', [data], { locale, consoleUrl: CONSOLE, ai })
      expect(m.subject).toContain(locale === 'fr' ? 'Résumé de veille' : 'vulnerability watch')
      expect(m.text).toContain('CVE-2026-3001')
      expect(m.text).toContain(`${CONSOLE}/veille`)
      expect(m.text).toContain('Une faille exploitée touche Portail.')
      expect(m.text).toContain('modele:7b')
      expect(m.html).not.toContain('<b>de</b>')
    }
    // Sans texte IA : le résumé part avec les seuls faits.
    expect(renderEmail('veille.weekly', [data], { locale: 'fr', consoleUrl: CONSOLE }).text).not.toContain('modele:7b')
    expect(roleAllows('viewer', 'veille.weekly')).toBe(true)
  })

  it('rafale : plusieurs événements dans un seul message', () => {
    const m = renderEmail('secret.new', [hostile, hostile, hostile], { locale: 'en', consoleUrl: CONSOLE })
    expect(m.subject).toContain('(3 ')
  })

  it('rafale de veille sur plusieurs projets : le sujet ne nomme aucun projet', () => {
    const p1: NotifyData = { title: 'CVE-2026-0001', project: { id: '00000000-0000-4000-8000-000000000011', slug: 'portail', name: 'Portail' } }
    const p2: NotifyData = { title: 'CVE-2026-0001', project: { id: '00000000-0000-4000-8000-000000000012', slug: 'facturation', name: 'Facturation' } }
    const both = renderEmail('veille.alert', [p1, p2], { locale: 'fr', consoleUrl: CONSOLE })
    expect(both.subject).not.toContain('Portail')
    expect(both.subject).not.toContain('Facturation')
    const same = renderEmail('veille.alert', [p1, p1], { locale: 'fr', consoleUrl: CONSOLE })
    expect(same.subject).toContain('Portail')
  })

  it('webhook : schéma versionné, données nettoyées', () => {
    const p = webhookPayload('gate.blocked', [hostile], { locale: 'fr', consoleUrl: CONSOLE, deliveryId: 'd-9', timestamp: 1_800_000_000 })
    expect(p).toMatchObject({ schema: 'scanoria-notification/1', event: 'gate.blocked', delivery: 'd-9', locale: 'fr' })
    const item = (p.items as Record<string, Record<string, unknown>>[])[0]!
    expect(item.facts).toEqual({ new_critical: 2, ok: true, note: 'https[:]//evil[.]exemple[.]test' })
    expect((item.items as unknown as { severity?: string }[])[1]!.severity).toBeUndefined()
    expect(String(item.project!.name)).not.toMatch(/[\r\n]/)
    // Le webhook transporte du texte (au destinataire de l'échapper) : une ligne, aucun contrôle.
    // eslint-disable-next-line no-control-regex
    expect(canonicalJson(p)).not.toMatch(/\\[rnt]|[\u0000-\u001F]/)
    expect(String((item.items as unknown as { label: string }[])[0]!.label)).toContain('@\u200Badmin')
  })

  it('message d’essai sans contenu d’analyse', () => {
    expect(renderTestEmail('fr').subject).toContain('essai')
    expect(renderTestEmail('en').text).toContain('works')
    expect(testWebhookPayload('en', 'd', 1_800_000_000)).toMatchObject({ event: 'notification.test', items: [] })
  })
})

describe('droits, contenu enregistré, recul', () => {
  it('le rôle borne les événements reçus', () => {
    expect(roleAllows('viewer', 'scan.failed')).toBe(true)
    expect(roleAllows('viewer', 'appliance.alert')).toBe(false)
    expect(roleAllows('operator', 'exception.expiring')).toBe(true)
    expect(roleAllows('operator', 'exception.requested')).toBe(false)
    expect(roleAllows('admin', 'module.vulnerable')).toBe(true)
    expect(roleAllows('inconnu', 'scan.failed')).toBe(false)
    expect(NOTIFY_EVENTS.every(e => roleAllows('admin', e))).toBe(true)
  })

  it('contenu masqué (secrets) et borné avant enregistrement', () => {
    const token = ['ghp', 'x'.repeat(4) + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6'].join('_')
    const d = prepareData({ title: `fuite ${token}`, items: Array.from({ length: 80 }, (_, i) => ({ kind: 'k', label: `l${i}` })) })!
    expect(JSON.stringify(d)).not.toContain(token)
    expect(d.items).toHaveLength(50)
    expect(prepareData(null as unknown as NotifyData)).toBeNull()
    const big = prepareData({ items: Array.from({ length: 50 }, () => ({ kind: 'k', label: 'x'.repeat(5000) })) })!
    expect(big.items).toHaveLength(5)
    expect(payloadSha256('scan.failed', { title: 'a' })).toMatch(/^[0-9a-f]{64}$/)
  })

  it('recul exponentiel plafonné à 6 h', () => {
    expect(backoffMs(1, () => 0.5)).toBe(30_000)
    expect(backoffMs(2, () => 0.5)).toBe(60_000)
    expect(backoffMs(MAX_ATTEMPTS, () => 0.5)).toBe(6 * 3600_000)
    expect(backoffMs(1, () => 0)).toBe(27_000)
  })

  it('erreur d’envoi sans le secret', () => {
    expect(safeError(new Error('auth failed for s3cr3t-value'), 's3cr3t-value')).not.toContain('s3cr3t-value')
    expect(new TransportError('E_X', 'boom').code).toBe('E_X')
  })
})

describe('configuration des canaux', () => {
  it('SMTP : STARTTLS par défaut, clair seulement avec la case explicite', () => {
    const c = SmtpConfig.parse({ host: 'smtp.exemple.test', from: 'scanoria@exemple.test' })
    expect(c).toMatchObject({ port: 587, security: 'starttls', allow_insecure: false, to: [] })
    expect(SmtpConfig.safeParse({ host: 'smtp.exemple.test', from: 'scanoria@exemple.test', security: 'none' }).success).toBe(false)
    expect(SmtpConfig.safeParse({ host: 'smtp.exemple.test', from: 'scanoria@exemple.test', security: 'none', allow_insecure: true }).success).toBe(true)
    // Pas d'authentification en clair, même consentie.
    expect(SmtpConfig.safeParse({ host: 'smtp.exemple.test', from: 'scanoria@exemple.test', security: 'none', allow_insecure: true, username: 'u' }).success).toBe(false)
    expect(SmtpConfig.safeParse({ host: 'smtp.exemple.test\r\nX', from: 'scanoria@exemple.test' }).success).toBe(false)
    expect(SmtpConfig.safeParse({ host: 'smtp.exemple.test', from: 'a@exemple.test\r\nBcc: b@exemple.test' }).success).toBe(false)
    expect(SmtpConfig.safeParse({ host: 'smtp.exemple.test', from: 'a@exemple.test', username: 'u\r\nx' }).success).toBe(false)
  })

  it('webhook : HTTPS seulement, sans identifiants dans l’adresse', () => {
    expect(WebhookConfig.safeParse({ url: 'https://hooks.exemple.test/x' }).success).toBe(true)
    expect(WebhookConfig.safeParse({ url: 'ftp://hooks.exemple.test/x' }).success).toBe(false)
    expect(WebhookConfig.safeParse({ url: 'https://user@hooks.exemple.test/x' }).success).toBe(false)
    expect(ChannelCreate.safeParse({ kind: 'webhook', name: 'w', config: { url: 'https://hooks.exemple.test' }, password: 'x' }).success).toBe(false)
  })
})

describe('événements de la 1.0 (socle, migration 025)', () => {
  it('backup.failed et login.failed : administrateurs seulement, rendus en français et en anglais', () => {
    for (const e of ['backup.failed', 'login.failed'] as const) {
      expect(NOTIFY_EVENTS).toContain(e)
      expect(roleAllows('admin', e)).toBe(true)
      expect(roleAllows('operator', e)).toBe(false)
      expect(roleAllows('viewer', e)).toBe(false)
      expect(eventSubject(e, 'fr')).not.toBe(eventSubject(e, 'en'))
    }
    const mail = renderEmail('login.failed', [{ title: 'n-admin', facts: { account: 'n-admin', method: 'ldap', provider: 'annuaire', failures: 5, locked_minutes: 15 }, link: '/system/audit' }], { locale: 'fr', consoleUrl: 'https://analyse.exemple.test' })
    expect(mail.subject).toBe('[Scanoria] Compte verrouillé')
    expect(mail.text).toContain('method : ldap')
    expect(mail.text).toContain('https://analyse.exemple.test/system/audit')
  })
})
