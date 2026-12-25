// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T8 (1.6.11) : certificat, chiffrement et enregistrements DNS d'une application.
// Un contrôle qui n'a pas abouti est « non vérifié », jamais « bon ».

import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { daysLeft, dnsIssues, dnsPartial, EXPIRING_DAYS, MODERN_PROTOCOLS, TLS_FLAWS, type DnsReport, type TlsCertificate, type TlsReport } from '#shared/online-tls'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'

export type TlsView = TlsReport & { scan_id: string, scan_number: number, at: string }
export type DnsView = DnsReport & { at: string }

type Tone = 'success' | 'warning' | 'error' | 'neutral'

function Expiry({ c }: { c: TlsCertificate }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const left = daysLeft(c.expires_at)
  const early = Date.parse(c.not_before) > Date.now()
  const status = left < 0 || early ? 'error' : left <= EXPIRING_DAYS ? 'warning' : 'success'
  const title = left < 0 ? t('online.tlsExpired') : early ? t('online.tlsEarly') : left === 0 ? t('online.tlsToday') : tn('online.tlsLeft', left)
  return (
    <Banner
      status={status}
      title={title}
      description={[t('online.tlsUntil', { date: fmt.date(c.expires_at) }), c.expires_for !== c.subject ? t('online.tlsUntilOther', { name: c.expires_for }) : ''].filter(Boolean).join(' ')}
      collapsible={false}
      data-testid="certificate-expiry"
    />
  )
}

function Checks({ label, items }: { label: string, items: { name: string, tone: Tone, text: string }[] }) {
  return (
    <VStack gap={2}>
      <Text weight="medium">{label}</Text>
      <VStack as="ul" gap={1.5}>
        {items.map(i => (
          <HStack as="li" key={i.name} gap={2} vAlign="center" wrap="wrap">
            <Badge variant={i.tone} label={i.text} />
            <Text>{i.name}</Text>
          </HStack>
        ))}
      </VStack>
    </VStack>
  )
}

function Report({ data }: { data: TlsView }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const source = (
    <Text type="supporting" color="secondary">
      <Link href={`/scans/${encodeURIComponent(data.scan_id)}`}>{t('online.scan', { number: data.scan_number })}</Link>
      {`, ${fmt.date(data.at)}`}
    </Text>
  )
  if (!data.https) return (
    <>
      <Banner status="warning" title={t('online.tlsNone')} description={t('online.tlsNoneHelp')} collapsible={false} />
      {source}
    </>
  )
  const c = data.certificate
  const more = c ? c.names_total - c.names.length : 0
  return (
    <>
      {c ? <Expiry c={c} /> : <Text as="p" display="block" color="secondary">{t('online.tlsNoCertificate')}</Text>}
      {c && (
        <MetadataList columns="multi">
          <MetadataListItem label={t('online.tlsSubject')}><Text wordBreak="break-word">{c.subject}</Text></MetadataListItem>
          <MetadataListItem label={t('online.tlsIssuer')}>
            <Text wordBreak="break-word">{`${c.issuer}${c.self_signed ? ` (${t('online.tlsSelfSigned')})` : c.trusted ? '' : ` (${t('online.tlsPrivate')})`}`}</Text>
          </MetadataListItem>
          <MetadataListItem label={t('online.tlsNames')}>
            <Text wordBreak="break-word">{`${c.names.join(', ') || t('common.none')}${more > 0 ? ` ${tn('online.tlsNamesMore', more)}` : ''}`}</Text>
          </MetadataListItem>
          <MetadataListItem label={t('online.tlsNameOk')}>{t(c.name_ok ? 'online.tlsYes' : 'online.tlsNo')}</MetadataListItem>
          <MetadataListItem label={t('online.tlsKey')}>{[c.key, c.bits ? t('online.tlsBits', { bits: c.bits }) : '', c.signature].filter(Boolean).join(', ')}</MetadataListItem>
        </MetadataList>
      )}
      <HStack gap={8} wrap="wrap" vAlign="start">
        <Checks
          label={t('online.tlsProtocols')}
          items={data.protocols.map((p) => {
            const modern = MODERN_PROTOCOLS.includes(p.name)
            const tone: Tone = p.accepted === null ? 'neutral' : p.accepted ? (modern ? 'success' : p.name.startsWith('SSL') ? 'error' : 'warning') : (modern ? 'neutral' : 'success')
            return { name: p.name, tone, text: t(p.accepted === null ? 'online.tlsUnchecked' : p.accepted ? 'online.tlsAccepted' : 'online.tlsRefused') }
          })}
        />
        <Checks
          label={t('online.tlsFlaws')}
          items={TLS_FLAWS.map((id) => {
            const found = data.flaws.find(f => f.id === id)?.found ?? null
            return { name: t(`online.tlsFlaw.${id}`), tone: found === null ? 'neutral' : found ? 'error' : 'success', text: t(found === null ? 'online.tlsUnchecked' : found ? 'online.tlsPresent' : 'online.tlsAbsent') }
          })}
        />
      </HStack>
      {data.weak_ciphers.length > 0 && (
        <VStack gap={1}>
          <Text weight="medium">{t('online.tlsWeak')}</Text>
          {data.weak_ciphers.map(w => <Text key={w} type="code" wordBreak="break-all">{w}</Text>)}
        </VStack>
      )}
      {source}
    </>
  )
}

export function TlsPanel({ tls, ready }: { tls: TlsView | null, ready: boolean }) {
  const { t } = useI18n()
  return (
    <Panel title={t('online.tlsTitle')} help={t('online.tlsHelp')} testId="tls">
      {tls && <Report data={tls} />}
      {!tls && ready && <Text as="p" display="block" color="secondary">{t('online.tlsWaiting')}</Text>}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t(tls ? 'online.tlsStopped' : 'online.tlsInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
    </Panel>
  )
}

export function DnsPanel({ dns }: { dns: DnsView | null }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const list = (v: string[] | null) => (v === null ? t('online.tlsUnchecked') : v.join(', ') || t('common.none'))
  const issues = dns ? dnsIssues(dns) : []
  return (
    <Panel title={t('online.dnsTitle')} help={t('online.dnsHelp')} testId="dns">
      {!dns && <Text as="p" display="block" color="secondary">{t('online.dnsWaiting')}</Text>}
      {dns?.literal && <Text as="p" display="block" color="secondary">{t('online.dnsLiteral')}</Text>}
      {dns && !dns.literal && (
        <>
          {issues.length > 0 && (
            <VStack as="ul" gap={2}>
              {issues.map(i => (
                <HStack as="li" key={i} gap={2} vAlign="center" wrap="wrap">
                  <Badge variant={i === 'no-caa' || i === 'ipv6-untested' ? 'info' : 'warning'} label={t(`online.dnsIssue.${i}`)} />
                  <Text>{t(`online.dnsIssueHelp.${i}`)}</Text>
                </HStack>
              ))}
            </VStack>
          )}
          {dnsPartial(dns)
            ? <Text as="p" display="block" color="secondary">{t('online.dnsPartial')}</Text>
            : issues.length === 0 && <Text as="p" display="block">{t('online.dnsNone')}</Text>}
          <MetadataList columns="multi">
            <MetadataListItem label={t('online.dnsAlias')}><Text wordBreak="break-word">{list(dns.cname)}</Text></MetadataListItem>
            <MetadataListItem label={t('online.dnsV4')}>{list(dns.ipv4)}</MetadataListItem>
            <MetadataListItem label={t('online.dnsV6')}>{list(dns.ipv6)}</MetadataListItem>
            <MetadataListItem label={t('online.dnsCaa')}>
              <Text wordBreak="break-word">{dns.caa ? `${[...new Set(dns.caa.issuers.map(i => i.value || t('online.dnsCaaNobody')))].join(', ') || t('common.none')}${dns.caa.at && dns.caa.at !== dns.host ? ` (${t('online.dnsCaaAt', { name: dns.caa.at })})` : ''}` : t('online.tlsUnchecked')}</Text>
            </MetadataListItem>
          </MetadataList>
        </>
      )}
      {dns && <Text type="supporting" color="secondary">{t('online.dnsAt', { date: fmt.date(dns.at) })}</Text>}
    </Panel>
  )
}
