// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T8 (1.6.11) : chiffrement, certificat (module sslyze, scan-tools/dast/tls_check.py)
// et enregistrements DNS (helper, check-dast-dns) d'une application en ligne.
// Les noms viennent du certificat ou du DNS de l'application : tout est revalidé.
// null = contrôle non abouti, jamais « bon ».

import { z } from 'zod'

export const TLS_FLAWS = ['heartbleed', 'ccs-injection', 'robot', 'compression', 'renegotiation'] as const
export const TLS_PROTOCOLS = ['SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3'] as const
export const MODERN_PROTOCOLS: readonly string[] = ['TLS 1.2', 'TLS 1.3']
/** Un certificat est signalé à partir de ce nombre de jours avant son échéance. */
export const EXPIRING_DAYS = 30

// eslint-disable-next-line no-control-regex
const text = (max: number) => z.string().max(max).transform(v => v.replace(/[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, ''))
const date = z.string().max(40).refine(v => !Number.isNaN(Date.parse(v)))
const yes = z.boolean().nullable().catch(null)

const certificate = z.object({
  subject: text(200), issuer: text(200), names: z.array(text(253)).max(30), names_total: z.number().int().min(0).max(100_000),
  not_before: date, expires_at: date, expires_for: text(200), key: text(20), bits: z.number().int().min(0).max(100_000).nullable(), signature: text(40),
  self_signed: z.boolean(), trusted: z.boolean(), name_ok: z.boolean(), chain: z.array(text(200)).max(6),
})
const tls = z.union([
  z.object({ https: z.literal(false) }),
  z.object({
    https: z.literal(true),
    protocols: z.array(z.object({ name: z.enum(TLS_PROTOCOLS), accepted: yes })).max(6),
    weak_ciphers: z.array(text(100)).max(20),
    flaws: z.array(z.object({ id: z.enum(TLS_FLAWS), found: yes })).max(TLS_FLAWS.length),
    certificate: certificate.nullable(),
  }),
])
export type TlsReport = z.infer<typeof tls>
export type TlsCertificate = z.infer<typeof certificate>

/** Lecture du relevé ; null si ce n'en est pas un. */
export function parseTls(v: unknown): TlsReport | null {
  const r = tls.safeParse(v)
  return r.success ? r.data : null
}

const names = (max: number) => z.array(text(253)).max(max).nullable()
const dns = z.union([
  z.object({ literal: z.literal(true) }),
  z.object({
    literal: z.literal(false), host: text(253), cname: names(8), ipv4: names(16), ipv6: names(16), pinned: names(8),
    caa: z.object({ at: text(253).nullable(), issuers: z.array(z.object({ tag: z.enum(['issue', 'issuewild']), value: text(253) })).max(10) }).nullable(),
  }),
])
export type DnsReport = z.infer<typeof dns>
export function parseDns(v: unknown): DnsReport | null {
  const r = dns.safeParse(v)
  return r.success ? r.data : null
}

/** Jours entiers avant une date ; négatif : passée. */
export const daysLeft = (iso: string, now = Date.now()) => Math.floor((Date.parse(iso) - now) / 86_400_000)

export const DNS_ISSUES = ['no-address', 'alias-broken', 'address-changed', 'ipv6-untested', 'no-caa'] as const
export type DnsIssue = (typeof DNS_ISSUES)[number]

/** Ce que le DNS a d'anormal ou de non testé ; une lecture sans réponse ne donne rien, l'écran la dit à part. */
export function dnsIssues(d: DnsReport): DnsIssue[] {
  if (d.literal) return []
  const out: DnsIssue[] = []
  if (d.ipv4?.length === 0 && d.ipv6?.length === 0) out.push(d.cname?.length ? 'alias-broken' : 'no-address')
  if (d.ipv4?.length && d.pinned && d.ipv4.some(a => !d.pinned!.includes(a))) out.push('address-changed')
  if (d.ipv6?.length) out.push('ipv6-untested')
  if (d.caa && !d.caa.issuers.length) out.push('no-caa')
  return out
}
export const dnsPartial = (d: DnsReport) => !d.literal && [d.cname, d.ipv4, d.ipv6, d.caa].includes(null)
