// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 (1.0 chantier D) : transports de production face à des récepteurs
// locaux (certificat généré à l'exécution) :
// - syslog UDP, TCP et TLS (cadrage par comptage d'octets, certificat
//   vérifié, AC du canal), trames écrites comptées en cas de coupure ;
// - faux Mattermost, Teams et Matrix en HTTPS (corps, en-têtes, jeton,
//   identifiant de transaction stable, aucune redirection suivie) ;
// - adresses interdites refusées (bouclage, appliance, HTTP en clair).
// Les récepteurs écoutent sur 127.0.0.1 : la politique d'adresses des tests
// accepte le bouclage, sauf dans les tests de refus.

import { execFileSync } from 'node:child_process'
import { createSocket, type Socket as UdpSocket } from 'node:dgram'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https'
import { createServer as createNetServer, type AddressInfo, type Server as NetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer as createTlsServer, type Server as TlsServer } from 'node:tls'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { checkHttpsUrl, hostRefusal, sendHttps, sendSyslogFrames, type OutboundPolicy } from '../../server/notify/outbound'
import { formatSyslog, octetFrame } from '../../server/notify/syslog-format'
import { nativeAddressRefusal, sendNative, sendNativeTest } from '../../server/notify/native'
import type { NotifyData } from '../../server/notify/render'

const open: OutboundPolicy = { fqdn: 'analyse.exemple.test', refuseAddress: () => false }
const strict: OutboundPolicy = { fqdn: 'analyse.exemple.test' }
let dir: string
let cert: string
let key: Buffer
let udp: UdpSocket
let udpPort: number
let tcp: NetServer
let tcpPort: number
let tls: TlsServer
let tlsPort: number
let https: HttpsServer
let httpsPort: number
const udpGot: string[] = []
const streamGot: Record<'tcp' | 'tls', string> = { tcp: '', tls: '' }
const hits: { method: string, path: string, headers: Record<string, unknown>, body: string }[] = []

/** Découpe un flux à comptage d'octets (RFC 6587 § 3.4.1). */
function unframe(buf: string): string[] {
  const b = Buffer.from(buf, 'utf8')
  const out: string[] = []
  let i = 0
  while (i < b.length) {
    const sp = b.indexOf(0x20, i)
    const len = Number(b.subarray(i, sp).toString('ascii'))
    out.push(b.subarray(sp + 1, sp + 1 + len).toString('utf8'))
    i = sp + 1 + len
  }
  return out
}

const listen = (s: NetServer | TlsServer | HttpsServer) => new Promise<number>(r => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)))

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'scanoria-syslog-tls-'))
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem'),
  ], { stdio: 'ignore' })
  cert = readFileSync(join(dir, 'cert.pem'), 'utf8')
  key = readFileSync(join(dir, 'key.pem'))
  udp = createSocket('udp4')
  udp.on('message', m => udpGot.push(m.toString('utf8')))
  udpPort = await new Promise<number>(r => udp.bind(0, '127.0.0.1', () => r(udp.address().port)))
  tcp = createNetServer(s => s.on('data', (d: Buffer) => (streamGot.tcp += d.toString('utf8'))))
  tcpPort = await listen(tcp)
  tls = createTlsServer({ key, cert }, s => s.on('data', (d: Buffer) => (streamGot.tls += d.toString('utf8'))))
  tlsPort = await listen(tls)
  https = createHttpsServer({ key, cert }, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString()))
    req.on('end', () => {
      hits.push({ method: req.method ?? '', path: req.url ?? '', headers: req.headers, body })
      if (req.url?.startsWith('/redirect')) {
        res.writeHead(302, { location: 'https://127.0.0.1/elsewhere' })
        res.end()
      }
      else if (req.url?.startsWith('/fail')) {
        res.writeHead(500)
        res.end()
      }
      else {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{"event_id":"$x"}')
      }
    })
  })
  httpsPort = await listen(https)
})

afterAll(async () => {
  udp.close()
  await Promise.all([tcp, tls, https].map(s => new Promise(r => s.close(r))))
  rmSync(dir, { recursive: true, force: true })
})

const frame = (n: number) => Buffer.from(formatSyslog({ facility: 'local0', severity: 'info', hostname: 'analyse.exemple.test', msgId: 'test', sd: [{ id: 'scanoria@32473', params: { n } }], msg: `trame ${n} é` }), 'utf8')
const settle = () => new Promise(r => setTimeout(r, 100))

describe('syslog : UDP, TCP, TLS', () => {
  it('UDP : un datagramme par trame', async () => {
    const r = await sendSyslogFrames({ host: '127.0.0.1', port: udpPort, transport: 'udp', ca_pem: null }, [frame(1), frame(2)], open, octetFrame)
    expect(r).toEqual({ written: 2, error: null })
    await settle()
    expect(udpGot.map(x => /trame (\d)/.exec(x)?.[1])).toEqual(['1', '2'])
  })

  it('TCP : cadrage par comptage d\'octets, UTF-8 compté en octets', async () => {
    const r = await sendSyslogFrames({ host: '127.0.0.1', port: tcpPort, transport: 'tcp', ca_pem: null }, [frame(3), frame(4)], open, octetFrame)
    expect(r.written).toBe(2)
    await settle()
    const frames = unframe(streamGot.tcp)
    expect(frames).toHaveLength(2)
    expect(frames[1]).toContain('trame 4 é')
  })

  it('TLS : certificat vérifié par l\'AC du canal ; refusé sans elle', async () => {
    const ok = await sendSyslogFrames({ host: '127.0.0.1', port: tlsPort, transport: 'tls', ca_pem: cert }, [frame(5)], open, octetFrame)
    expect(ok).toEqual({ written: 1, error: null })
    await settle()
    expect(unframe(streamGot.tls)[0]).toContain('trame 5')
    const ko = await sendSyslogFrames({ host: '127.0.0.1', port: tlsPort, transport: 'tls', ca_pem: null }, [frame(6)], open, octetFrame)
    expect(ko.written).toBe(0)
    expect(ko.error?.code).toBe('E_SYSLOG_SEND')
  })

  it('récepteur absent : aucune trame comptée, erreur sans secret', async () => {
    const closed = createNetServer()
    const port = await listen(closed)
    await new Promise(r => closed.close(r))
    const r = await sendSyslogFrames({ host: '127.0.0.1', port, transport: 'tcp', ca_pem: null }, [frame(7)], open, octetFrame)
    expect(r.written).toBe(0)
    expect(r.error?.message).toMatch(/^E_SYSLOG_SEND: network error \(ECONNREFUSED\)$/)
  })

  it('bouclage et appliance refusés par la politique par défaut', async () => {
    const r = await sendSyslogFrames({ host: '127.0.0.1', port: udpPort, transport: 'udp', ca_pem: null }, [frame(8)], strict, octetFrame)
    expect(r.error?.code).toBe('E_NOTIFY_ADDRESS_LOCAL')
    const a = await sendSyslogFrames({ host: 'siem.analyse.exemple.test', port: 6514, transport: 'tls', ca_pem: null }, [frame(9)], strict, octetFrame)
    expect(a.error?.code).toBe('E_NOTIFY_ADDRESS_APPLIANCE')
  })
})

describe('adresses des canaux natifs', () => {
  it('HTTPS seulement, sans identifiant ; ni bouclage, ni lien local, ni appliance', () => {
    expect(() => checkHttpsUrl('http://chat.exemple.test/hooks/x', strict)).toThrow(/E_NOTIFY_ADDRESS/)
    expect(() => checkHttpsUrl('https://user:pw@chat.exemple.test/hooks/x', strict)).toThrow(/E_NOTIFY_ADDRESS/)
    for (const h of ['localhost', 'a.localhost', '127.0.0.1', '[::1]', '169.254.169.254', '0.0.0.0']) expect(hostRefusal(h, strict)).toBe('E_NOTIFY_ADDRESS_LOCAL')
    expect(hostRefusal('analyse.exemple.test', strict)).toBe('E_NOTIFY_ADDRESS_APPLIANCE')
    expect(hostRefusal('sonarqube.analyse.exemple.test.', strict)).toBe('E_NOTIFY_ADDRESS_APPLIANCE')
    expect(hostRefusal('chat.exemple.test', strict)).toBeNull()
    expect(nativeAddressRefusal('mattermost', { host: null, channel: null, ca_pem: null, locale: 'fr' }, 'https://127.0.0.1/hooks/x', strict)).toBe('E_NOTIFY_ADDRESS_LOCAL')
    expect(nativeAddressRefusal('matrix', { homeserver: 'https://analyse.exemple.test', room_id: '!a:exemple.test' }, 'jeton-de-test', strict)).toBe('E_NOTIFY_ADDRESS_APPLIANCE')
    expect(nativeAddressRefusal('syslog', { host: '::1' }, null, strict)).toBe('E_NOTIFY_ADDRESS_LOCAL')
    expect(nativeAddressRefusal('teams', { host: null }, 'https://teams.exemple.test/workflows/x', strict)).toBeNull()
  })

  it('aucune redirection suivie, statut non 2xx en erreur', async () => {
    await expect(sendHttps({ url: `https://127.0.0.1:${httpsPort}/redirect`, method: 'POST', headers: {}, body: '{}', ca_pem: cert }, open)).rejects.toMatchObject({ code: 'E_NOTIFY_STATUS' })
    await expect(sendHttps({ url: `https://127.0.0.1:${httpsPort}/fail`, method: 'POST', headers: {}, body: '{}', ca_pem: cert }, open)).rejects.toThrow(/HTTP 500/)
    await expect(sendHttps({ url: `https://127.0.0.1:${httpsPort}/ok`, method: 'POST', headers: {}, body: '{}', ca_pem: null }, open)).rejects.toMatchObject({ code: 'E_NOTIFY_SEND' })
  })
})

describe('faux Mattermost, Teams et Matrix', () => {
  const data: NotifyData[] = [{
    project: { id: '5f0c3a4e-2b1d-4c6e-9f8a-7b6c5d4e3f2a', slug: 'portail', name: 'Portail [clic](https://evil.exemple.test) @channel' },
    scan: { id: '0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f', number: 12, verdict: 'failed' },
    items: [{ kind: 'finding', label: '![img](https://evil.exemple.test/p.png) **gras** <b>x</b>', severity: 'high' }],
    link: '/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f',
  }]
  const base = (kind: 'mattermost' | 'teams' | 'matrix', config: Record<string, unknown>, secret: string) => ({
    kind, config, secret, event: 'gate.blocked' as const, group: data, ctx: { locale: 'fr' as const, consoleUrl: 'https://analyse.exemple.test' },
    deliveryId: '11111111-2222-4333-8444-555555555555', hostname: 'analyse.exemple.test', policy: open, now: new Date(),
  })

  it('Mattermost : texte Markdown échappé, mentions neutralisées, seul lien vers la console', async () => {
    hits.length = 0
    await sendNative(base('mattermost', { host: '127.0.0.1', channel: 'securite', ca_pem: cert, locale: 'fr' }, `https://127.0.0.1:${httpsPort}/hooks/cle-secrete`))
    expect(hits).toHaveLength(1)
    expect(hits[0]!.path).toBe('/hooks/cle-secrete')
    const body = JSON.parse(hits[0]!.body) as { text: string, channel: string, username: string }
    expect(body).toMatchObject({ channel: 'securite', username: 'Scanoria' })
    expect(body.text).toContain('@\u200Bchannel')
    expect(body.text).not.toMatch(/\]\(https:\/\/evil/)
    expect(body.text).not.toMatch(/!\[img\]/)
    expect(body.text).toContain('\\*\\*gras\\*\\*')
    expect([...body.text.matchAll(/\]\((https:[^)]+)\)/g)].map(m => m[1])).toEqual(['https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f'])
  })

  it('Teams : carte adaptative, action vers la console seulement ; format texte possible', async () => {
    hits.length = 0
    await sendNative(base('teams', { host: '127.0.0.1', format: 'adaptive-card', ca_pem: cert, locale: 'fr' }, `https://127.0.0.1:${httpsPort}/workflows/cle`))
    const card = JSON.parse(hits[0]!.body) as { type: string, attachments: { contentType: string, content: { type: string, body: { text: string }[], actions: { url: string }[] } }[] }
    expect(card.type).toBe('message')
    expect(card.attachments[0]!.contentType).toBe('application/vnd.microsoft.card.adaptive')
    expect(card.attachments[0]!.content.actions.map(a => a.url)).toEqual(['https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f'])
    const texts = card.attachments[0]!.content.body.map(b => b.text).join('\n')
    expect(texts).not.toMatch(/\]\(https/)
    expect(texts).not.toContain('**gras**')
    expect(hits[0]!.body).not.toContain('http://')
    await sendNative(base('teams', { host: '127.0.0.1', format: 'text', ca_pem: cert, locale: 'en' }, `https://127.0.0.1:${httpsPort}/workflows/cle`))
    expect(JSON.parse(hits[1]!.body)).toHaveProperty('text')
  })

  it('Matrix : PUT avec jeton porteur, transaction = envoi (relance sans doublon), HTML échappé, aucune mention', async () => {
    hits.length = 0
    const s = base('matrix', { homeserver: `https://127.0.0.1:${httpsPort}`, room_id: '!salon:exemple.test', ca_pem: cert, locale: 'fr' }, 'syt_jeton_de_test_123')
    await sendNative(s)
    await sendNative(s)
    expect(hits).toHaveLength(2)
    expect(hits[0]!.method).toBe('PUT')
    expect(hits[0]!.path).toBe('/_matrix/client/v3/rooms/!salon%3Aexemple.test/send/m.room.message/scanoria-11111111-2222-4333-8444-555555555555')
    expect(hits[1]!.path).toBe(hits[0]!.path)
    expect(hits[0]!.headers.authorization).toBe('Bearer syt_jeton_de_test_123')
    const msg = JSON.parse(hits[0]!.body) as Record<string, unknown>
    expect(msg['m.mentions']).toEqual({})
    expect(msg.msgtype).toBe('m.notice')
    expect(String(msg.formatted_body)).not.toContain('<b>x</b>')
    expect(String(msg.formatted_body)).toContain('&lt;b&gt;x&lt;/b&gt;')
    expect([...String(msg.formatted_body).matchAll(/href="([^"]+)"/g)].map(m => m[1])).toEqual(['https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f'])
  })

  it('message d\'essai par chaque canal ; syslog compris', async () => {
    hits.length = 0
    udpGot.length = 0
    const common = { deliveryId: '22222222-2222-4333-8444-555555555555', hostname: 'analyse.exemple.test', policy: open, now: new Date(), locale: 'en' as const }
    await sendNativeTest({ ...common, kind: 'mattermost', config: { host: null, ca_pem: cert }, secret: `https://127.0.0.1:${httpsPort}/hooks/x` })
    await sendNativeTest({ ...common, kind: 'teams', config: { host: null, ca_pem: cert }, secret: `https://127.0.0.1:${httpsPort}/workflows/x` })
    await sendNativeTest({ ...common, kind: 'matrix', config: { homeserver: `https://127.0.0.1:${httpsPort}`, room_id: '!a:exemple.test', ca_pem: cert }, secret: 'syt_jeton_de_test_123' })
    await sendNativeTest({ ...common, kind: 'syslog', config: { host: '127.0.0.1', port: udpPort, transport: 'udp', allow_insecure: true }, secret: null })
    await settle()
    expect(hits).toHaveLength(3)
    expect(hits.every(h => h.body.includes('Test message'))).toBe(true)
    expect(udpGot[0]).toContain('notification.test')
  })
})
