// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 (0.9 chantier A) : transports de production face à des serveurs locaux
// (certificat généré à l'exécution) : webhook HTTPS (AC exigée, statut,
// aucune redirection suivie) et SMTP en TLS implicite (authentification,
// message reçu, mot de passe jamais dans l'erreur). b41-live.sh fait les
// mêmes envois vers de vrais serveurs en conteneur.

import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer as createTlsServer, type Server as TlsServer } from 'node:tls'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { postWebhook, sendEmail, TransportError } from '../../server/notify/transport'
import { SmtpConfig, WebhookConfig } from '../../server/notify/config'
import { renderTestEmail } from '../../server/notify/render'

let dir: string
let cert: string
let key: Buffer
let https: Server
let httpsPort: number
let smtp: TlsServer
let smtpPort: number
const received: { path: string, headers: Record<string, unknown>, body: string }[] = []
const mails: { lines: string[], auth: string | null }[] = []
const PASSWORD = ['mot', 'de', 'passe', String(Date.now())].join('-')

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'scanoria-notify-tls-'))
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem'),
  ], { stdio: 'ignore' })
  cert = readFileSync(join(dir, 'cert.pem'), 'utf8')
  key = readFileSync(join(dir, 'key.pem'))
  https = createServer({ key, cert }, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString()))
    req.on('end', () => {
      received.push({ path: req.url ?? '', headers: req.headers, body })
      if (req.url === '/redirect') {
        res.writeHead(302, { location: 'https://localhost/elsewhere' })
        res.end()
      }
      else if (req.url === '/fail') {
        res.writeHead(503)
        res.end('x'.repeat(100_000))
      }
      else {
        res.writeHead(204)
        res.end()
      }
    })
  })
  await new Promise<void>(resolve => https.listen(0, '127.0.0.1', resolve))
  httpsPort = (https.address() as AddressInfo).port

  // Serveur SMTP minimal en TLS implicite : juste ce qu'un client conforme demande.
  smtp = createTlsServer({ key, cert }, (sock) => {
    const mail = { lines: [] as string[], auth: null as string | null }
    let data = false
    let buf = ''
    sock.write('220 localhost ESMTP test\r\n')
    sock.on('data', (chunk: Buffer) => {
      buf += chunk.toString()
      let i: number
      while ((i = buf.indexOf('\r\n')) >= 0) {
        const line = buf.slice(0, i)
        buf = buf.slice(i + 2)
        if (data) {
          if (line === '.') {
            data = false
            mails.push(mail)
            sock.write('250 OK queued\r\n')
          }
          else mail.lines.push(line)
          continue
        }
        const cmd = line.slice(0, 4).toUpperCase()
        if (cmd === 'EHLO') sock.write('250-localhost\r\n250 AUTH PLAIN\r\n')
        else if (cmd === 'AUTH') {
          const plain = Buffer.from(line.split(' ')[2] ?? '', 'base64').toString().split('\0')
          mail.auth = plain[1] ?? null
          sock.write(plain[2] === PASSWORD ? '235 OK\r\n' : '535 authentication failed\r\n')
        }
        else if (cmd === 'MAIL' || cmd === 'RCPT') sock.write('250 OK\r\n')
        else if (cmd === 'DATA') {
          data = true
          sock.write('354 go\r\n')
        }
        else if (cmd === 'QUIT') sock.end('221 bye\r\n')
        else sock.write('250 OK\r\n')
      }
    })
    sock.on('error', () => undefined)
  })
  await new Promise<void>(resolve => smtp.listen(0, '127.0.0.1', resolve))
  smtpPort = (smtp.address() as AddressInfo).port
})

afterAll(async () => {
  await new Promise<void>(resolve => https.close(() => resolve()))
  await new Promise<void>(resolve => smtp.close(() => resolve()))
  rmSync(dir, { recursive: true, force: true })
})

const hook = (path: string, ca: string | null = cert) => WebhookConfig.parse({ url: `https://localhost:${httpsPort}${path}`, ca_pem: ca })

describe('webhook HTTPS', () => {
  it('envoi accepté avec l\'AC fournie, en-têtes et corps transmis', async () => {
    expect(await postWebhook(hook('/ok'), { 'X-Scanoria-Event': 'scan.failed', 'Content-Type': 'application/json' }, '{"a":1}')).toBe(204)
    const r = received.at(-1)!
    expect(r.body).toBe('{"a":1}')
    expect(r.headers['x-scanoria-event']).toBe('scan.failed')
  })

  it('certificat inconnu, redirection et statut d\'erreur refusés', async () => {
    await expect(postWebhook(hook('/ok', null), {}, '{}')).rejects.toMatchObject({ code: 'E_WEBHOOK_SEND' })
    await expect(postWebhook(hook('/redirect'), {}, '{}')).rejects.toMatchObject({ code: 'E_WEBHOOK_STATUS' })
    expect(received.filter(r => r.path === '/elsewhere')).toHaveLength(0)
    await expect(postWebhook(hook('/fail'), {}, '{}')).rejects.toThrow(/HTTP 503/)
    await expect(postWebhook({ url: 'ftp://localhost/x', ca_pem: null, locale: 'fr' }, {}, '{}')).rejects.toBeInstanceOf(TransportError)
  })
})

describe('SMTP', () => {
  const cfg = (over: Record<string, unknown> = {}) => SmtpConfig.parse({ host: 'localhost', port: smtpPort, security: 'tls', from: 'scanoria@exemple.test', username: 'scanoria', ca_pem: cert, ...over })

  it('TLS implicite authentifié : message reçu, en-têtes automatiques', async () => {
    await sendEmail(cfg(), PASSWORD, ['secu@exemple.test'], renderTestEmail('fr'))
    const m = mails.at(-1)!
    expect(m.auth).toBe('scanoria')
    const head = m.lines.slice(0, m.lines.indexOf(''))
    expect(head.filter(l => /^subject:/i.test(l))).toHaveLength(1)
    expect(head.some(l => /^auto-submitted: auto-generated/i.test(l))).toBe(true)
    expect(head.some(l => /^bcc:/i.test(l))).toBe(false)
  })

  it('pièce jointe CSV transmise (vue consolidée de la semaine)', async () => {
    const mail = { ...renderTestEmail('fr'), attachments: [{ filename: 'scanoria-vue-consolidee-2026-W50.csv', content: 'a;b\r\n1;2\r\n', contentType: 'text/csv; charset=utf-8' }] }
    await sendEmail(cfg(), PASSWORD, ['secu@exemple.test'], mail)
    const body = mails.at(-1)!.lines.join('\n')
    expect(body).toMatch(/content-type: multipart\/mixed/i)
    expect(body).toContain('filename=scanoria-vue-consolidee-2026-W50.csv')
    expect(body).toMatch(/content-type: text\/csv/i)
  })

  it('mot de passe faux ou AC absente : erreur sans le mot de passe', async () => {
    const wrong = `${PASSWORD}-faux`
    const err = await sendEmail(cfg(), wrong, ['secu@exemple.test'], renderTestEmail('en')).then(() => null, (e: unknown) => e as TransportError)
    expect(err).toBeInstanceOf(TransportError)
    expect(err!.message).not.toContain(wrong)
    await expect(sendEmail(cfg({ ca_pem: null }), PASSWORD, ['secu@exemple.test'], renderTestEmail('en'))).rejects.toMatchObject({ code: 'E_SMTP_SEND' })
  })

  it('clair refusé sans consentement explicite, même si la configuration est forcée', async () => {
    const forced = { ...cfg(), security: 'none' as const, allow_insecure: false }
    await expect(sendEmail(forced, PASSWORD, ['secu@exemple.test'], renderTestEmail('fr'))).rejects.toMatchObject({ code: 'E_SMTP_INSECURE' })
  })
})
