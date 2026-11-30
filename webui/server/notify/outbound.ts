// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 : envois sortants des canaux natifs (Mattermost, Teams, Matrix) et du
// canal syslog.
// - Adresses validées : HTTPS seulement pour les canaux HTTP, aucun
//   identifiant dans l'URL, aucun nom ou adresse de bouclage, de lien local,
//   de multidiffusion, ni de l'appliance elle-même (son nom, ses sous-noms,
//   les adresses de ses interfaces). Le nom est résolu une seule fois, au
//   moment de la connexion, et toutes ses adresses sont contrôlées.
// - HTTPS : certificat vérifié (par l'AC du canal si elle est fournie, à la place de celles du système),
//   TLS 1.2 au moins, aucune redirection suivie, délai total borné, réponse lue au
//   plus 64 Kio ; un code 2xx vaut réussite.
// - Syslog : UDP (un datagramme par trame), TCP ou TLS (cadrage par
//   comptage d'octets), TLS avec vérification du certificat et du nom.
// Aucune erreur ne contient de secret : les messages ne portent qu'un code.
// Sans dépendance hors de Node et de forges/http.ts : aussi chargé par tests/b54-supervision.sh.

import { createSocket } from 'node:dgram'
import { lookup as dnsLookup, type LookupAddress } from 'node:dns'
import { request as httpsRequest } from 'node:https'
import { connect as netConnect, isIP, type Socket } from 'node:net'
import { networkInterfaces } from 'node:os'
import { connect as tlsConnect } from 'node:tls'
import { forbiddenResolvedAddress } from '../forges/http'

export const SEND_TIMEOUT_MS = 15_000

/** Erreur d'envoi : un code stable, un message sans secret (même forme que TransportError du notifier). */
export class TransportError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message)
  }
}

/** Erreur d'envoi dont le message commence par son code (affiché tel quel dans la console). */
function fail(code: string, message: string): TransportError {
  return new TransportError(code, `${code}: ${message}`)
}

const LOOPBACK_NAME_RE = /^(localhost|.+\.localhost|localhost\.localdomain|ip6-localhost|ip6-loopback)$/i

/** Adresses des interfaces de l'appliance (bouclage compris). */
export function applianceAddresses(): Set<string> {
  const out = new Set<string>()
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) out.add(a.address.toLowerCase().replace(/%.*$/, ''))
  }
  return out
}

export interface OutboundPolicy {
  /** Nom complet de l'appliance (ses sous-noms sont refusés aussi). */
  fqdn: string | null
  /** Adresse résolue refusée (défaut : bouclage, lien local, multidiffusion, appliance). */
  refuseAddress?: (address: string) => boolean
}

function normHost(h: string): string {
  return h.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase()
}

export function defaultRefuse(address: string): boolean {
  const a = address.toLowerCase().replace(/%.*$/, '')
  return forbiddenResolvedAddress(a) || applianceAddresses().has(a)
}

/** Nom ou adresse littérale refusés avant toute résolution ; rend un code d'erreur ou null. */
export function hostRefusal(host: string, policy: OutboundPolicy): string | null {
  const h = normHost(host)
  if (!h || h.length > 253) return 'E_NOTIFY_ADDRESS'
  if (LOOPBACK_NAME_RE.test(h)) return 'E_NOTIFY_ADDRESS_LOCAL'
  const fqdn = policy.fqdn ? normHost(policy.fqdn) : null
  if (fqdn && (h === fqdn || h.endsWith(`.${fqdn}`))) return 'E_NOTIFY_ADDRESS_APPLIANCE'
  if (isIP(h) && (policy.refuseAddress ?? defaultRefuse)(h)) return 'E_NOTIFY_ADDRESS_LOCAL'
  return null
}

/** URL HTTPS d'un canal : rend l'URL normalisée, ou lève TransportError. */
export function checkHttpsUrl(raw: string, policy: OutboundPolicy): URL {
  let u: URL
  try {
    u = new URL(raw.trim())
  }
  catch {
    throw fail('E_NOTIFY_ADDRESS', 'invalid URL')
  }
  if (u.protocol !== 'https:' || u.username || u.password || raw.includes('@') || u.hash) throw fail('E_NOTIFY_ADDRESS', 'URL must be HTTPS without credentials')
  const refusal = hostRefusal(u.hostname, policy)
  if (refusal) throw fail(refusal, 'address refused')
  return u
}

type LookupCb = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void

class AddressRefused extends Error {
  readonly code = 'E_NOTIFY_ADDRESS_LOCAL'
}

/** Résolution contrôlée : toutes les adresses du nom sont vérifiées, au moment de la connexion. */
export function guardedLookup(refuse: (a: string) => boolean) {
  return (hostname: string, options: { all?: boolean, family?: number | string }, cb: LookupCb) => {
    const f = options.family === 'IPv4' ? 4 : options.family === 'IPv6' ? 6 : Number(options.family) || 0
    dnsLookup(hostname, { family: f as 0 | 4 | 6, all: true }, (err, addresses) => {
      if (err) return cb(err, '')
      const list = addresses as LookupAddress[]
      if (!list.length || list.some(a => refuse(a.address))) return cb(new AddressRefused(hostname), '')
      if (options.all) cb(null, list)
      else cb(null, list[0]!.address, list[0]!.family)
    })
  }
}

function networkError(err: unknown, prefix: string): TransportError {
  const e = err as NodeJS.ErrnoException
  if (e instanceof TransportError) return e
  if (e?.code === 'E_NOTIFY_ADDRESS_LOCAL') return fail('E_NOTIFY_ADDRESS_LOCAL', 'resolved address refused')
  const code = typeof e?.code === 'string' && /^[A-Z0-9_]{2,40}$/.test(e.code) ? e.code : 'error'
  return fail(`${prefix}_SEND`, `network error (${code})`)
}

export interface HttpsCall {
  url: string
  method: 'POST' | 'PUT'
  headers: Record<string, string>
  body: string
  ca_pem: string | null
}

/** Requête HTTPS JSON d'un canal natif ; rend le code HTTP 2xx, sinon lève TransportError. */
export async function sendHttps(call: HttpsCall, policy: OutboundPolicy): Promise<number> {
  const url = checkHttpsUrl(call.url, policy)
  const refuse = policy.refuseAddress ?? defaultRefuse
  return await new Promise<number>((resolve, reject) => {
    const req = httpsRequest(url, {
      method: call.method,
      headers: { 'content-type': 'application/json; charset=utf-8', 'user-agent': 'scanoria-notifier', ...call.headers, 'content-length': String(Buffer.byteLength(call.body, 'utf8')) },
      timeout: SEND_TIMEOUT_MS,
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      lookup: isIP(normHost(url.hostname)) ? undefined : guardedLookup(refuse) as never,
      ...(call.ca_pem ? { ca: [call.ca_pem] } : {}),
    }, (res) => {
      let seen = 0
      const code = res.statusCode ?? 0
      const settle = () => {
        if (code >= 200 && code < 300) resolve(code)
        else reject(fail('E_NOTIFY_STATUS', `receiver answered HTTP ${code}`))
      }
      res.on('data', (chunk: Buffer) => {
        seen += chunk.length
        if (seen > 64 * 1024) res.destroy()
      })
      res.on('end', settle)
      res.on('close', settle)
      res.on('error', settle)
    })
    const expire = () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }))
    // Délai d'inactivité, et délai total : un récepteur qui répond au compte-gouttes ne retient pas l'envoi.
    const total = setTimeout(expire, 2 * SEND_TIMEOUT_MS)
    total.unref()
    req.on('close', () => clearTimeout(total))
    req.on('timeout', expire)
    req.on('error', err => reject(networkError(err, 'E_NOTIFY')))
    req.end(call.body)
  })
}

// ---- syslog -------------------------------------------------------------------------

export interface SyslogTarget {
  host: string
  port: number
  transport: 'udp' | 'tcp' | 'tls'
  ca_pem: string | null
}

/** Rend le nombre de trames écrites avant une erreur éventuelle (reprise du journal d'audit). */
export interface SyslogResult { written: number, error: TransportError | null }

async function resolveTarget(t: SyslogTarget, policy: OutboundPolicy): Promise<{ address: string, family: 4 | 6 }> {
  const refusal = hostRefusal(t.host, policy)
  if (refusal) throw fail(refusal, 'address refused')
  const refuse = policy.refuseAddress ?? defaultRefuse
  const h = normHost(t.host)
  if (isIP(h)) return { address: h, family: isIP(h) as 4 | 6 }
  return await new Promise((resolve, reject) => {
    guardedLookup(refuse)(h, { all: false }, (err, address, family) => {
      if (err) reject(networkError(err, 'E_SYSLOG'))
      else resolve({ address: address as string, family: (family === 6 ? 6 : 4) })
    })
  })
}

/**
 * Envoie des trames (déjà bornées) dans l'ordre. UDP : un datagramme chacune.
 * TCP et TLS : une connexion, cadrage par comptage d'octets ; une trame compte
 * comme écrite quand le noyau l'a acceptée.
 */
export async function sendSyslogFrames(t: SyslogTarget, frames: Buffer[], policy: OutboundPolicy, framed: (f: Buffer) => Buffer): Promise<SyslogResult> {
  if (!frames.length) return { written: 0, error: null }
  let target: { address: string, family: 4 | 6 }
  try {
    target = await resolveTarget(t, policy)
  }
  catch (err) {
    return { written: 0, error: networkError(err, 'E_SYSLOG') }
  }
  if (t.transport === 'udp') {
    const sock = createSocket(target.family === 6 ? 'udp6' : 'udp4')
    let written = 0
    try {
      for (const f of frames) {
        await new Promise<void>((resolve, reject) => sock.send(f, t.port, target.address, err => (err ? reject(err) : resolve())))
        written += 1
      }
      return { written, error: null }
    }
    catch (err) {
      return { written, error: networkError(err, 'E_SYSLOG') }
    }
    finally {
      sock.close()
    }
  }
  return await new Promise<SyslogResult>((resolve) => {
    let written = 0
    let done = false
    let sock: Socket
    const finish = (error: TransportError | null) => {
      if (done) return
      done = true
      sock.destroy()
      resolve({ written, error })
    }
    const writeAll = async () => {
      for (const f of frames) {
        await new Promise<void>((res, rej) => sock.write(framed(f), err => (err ? rej(err) : res())))
        written += 1
      }
      sock.end(() => finish(null))
    }
    const onReady = () => {
      writeAll().catch(err => finish(networkError(err, 'E_SYSLOG')))
    }
    if (t.transport === 'tls') {
      sock = tlsConnect({
        host: target.address,
        port: t.port,
        servername: isIP(normHost(t.host)) ? undefined : normHost(t.host),
        minVersion: 'TLSv1.2',
        rejectUnauthorized: true,
        ...(t.ca_pem ? { ca: [t.ca_pem] } : {}),
      }, onReady)
    }
    else {
      sock = netConnect({ host: target.address, port: t.port }, onReady)
    }
    const expire = () => finish(fail('E_SYSLOG_SEND', 'network error (ETIMEDOUT)'))
    const total = setTimeout(expire, 2 * SEND_TIMEOUT_MS)
    total.unref()
    sock.on('close', () => clearTimeout(total))
    sock.setTimeout(SEND_TIMEOUT_MS, expire)
    sock.on('error', err => finish(networkError(err, 'E_SYSLOG')))
  })
}
