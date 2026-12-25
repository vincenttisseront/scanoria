// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// T4 (1.6.9) : routes du code comparées aux routes en ligne. Une route que le
// test n'a pas demandée, ou dont la réponse ne prouve rien, le dit.

import { useEffect, useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Link } from '@astryxdesign/core/Link'
import { Pagination } from '@astryxdesign/core/Pagination'
import { Selector } from '@astryxdesign/core/Selector'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { VStack } from '@astryxdesign/core/VStack'
import { ROUTE_GROUPS, routeGroups, type OnlineRoute, type RouteGroup, type RouteState, type RoutesReport } from '#shared/online-routes'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'

export interface RoutesView extends RoutesReport { scan_id: string, scan_number: number, at: string }

const PAGE = 15
const VARIANT: Record<RouteState, 'success' | 'warning' | 'error' | 'info' | 'neutral'> = {
  open: 'info', protected: 'success', redirect: 'neutral', absent: 'neutral', error: 'warning', unknown: 'neutral', skipped: 'neutral',
}

function Row({ r, declared }: { r: OnlineRoute, declared: boolean }) {
  const { t } = useI18n()
  const notes = [
    declared ? t(`online.routesCode.${r.code}`) : '',
    r.under ? t('online.routesUnder', { path: r.under }) : '',
    r.why ? t(`online.routesWhy.${r.why}`) : '',
    r.flag ? t(`online.routesFlag.${r.flag}`) : '',
  ].filter(Boolean)
  return (
    <VStack as="li" gap={0.5}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge variant={r.flag ? 'warning' : VARIANT[r.online]} label={t(`online.routesStates.${r.online}`)} />
        <Text type="code" wordBreak="break-all">{`${r.method} ${r.path}`}</Text>
        {r.status !== null && <Text type="supporting" color="secondary">{t('online.routesStatus', { status: r.status })}</Text>}
      </HStack>
      <Text type="supporting" color="secondary">{notes.join(' ')}</Text>
    </VStack>
  )
}

function Report({ data }: { data: RoutesView }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const groups = routeGroups(data)
  const first: RouteGroup = groups.attention.length ? 'attention' : ROUTE_GROUPS.find(g => groups[g].length) ?? 'open'
  const [group, setGroup] = useState<RouteGroup>(first)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  // Seulement à un nouveau relevé : le choix de l’utilisateur reste sinon.
  useEffect(() => {
    setGroup(first)
  }, [data.scan_id])
  useEffect(() => setPage(1), [group, search, data.scan_id])
  const wanted = search.trim().toLowerCase()
  const rows = groups[group].filter(r => !wanted || r.path.toLowerCase().includes(wanted))
  const cut = data.online_total - data.online.length
  return (
    <>
      <Text as="p" display="block">
        {groups.attention.length
          ? tn('online.routesAttention', groups.attention.length)
          : !data.declared ? t('online.routesNoCode') : t(data.complete ? 'online.routesNone' : 'online.routesNonePartial')}
      </Text>
      {!data.declared && groups.attention.length > 0 && <Text as="p" display="block" color="secondary">{t('online.routesNoCode')}</Text>}
      {!data.gated ? null : <Text as="p" display="block" color="secondary">{t('online.routesGated')}</Text>}
      {!data.complete && <Text as="p" display="block" color="secondary">{t('online.routesPartial')}</Text>}
      <HStack gap={3} vAlign="end" wrap="wrap">
        <Selector
          label={t('online.routesShow')}
          value={group}
          width={300}
          options={ROUTE_GROUPS.map(g => ({ value: g, label: `${t(g === 'undeclared' && !data.declared ? 'online.routesSeen' : `online.routesGroups.${g}`)} (${fmt.count(groups[g].length)})` }))}
          onChange={v => setGroup((v ?? first) as RouteGroup)}
        />
        <TextInput label={t('online.routesSearch')} value={search} onChange={setSearch} startIcon="search" width={260} />
      </HStack>
      <Text type="supporting" color="secondary">{t(group === 'undeclared' && !data.declared ? 'online.routesSeenHelp' : `online.routesGroupHelp.${group}`)}</Text>
      {rows.length
        ? <VStack as="ul" gap={3} data-testid="routes-list">{rows.slice((page - 1) * PAGE, page * PAGE).map(r => <Row key={`${r.code}:${r.method}:${r.path}`} r={r} declared={data.declared} />)}</VStack>
        : <EmptyState title={t('common.none')} isCompact />}
      {rows.length > PAGE && (
        <HStack hAlign="end">
          <Pagination page={page} onChange={setPage} totalItems={rows.length} pageSize={PAGE} label={t('online.routesTitle')} />
        </HStack>
      )}
      {group === 'undeclared' && cut > 0 && <Text type="supporting" color="secondary">{tn('online.routesCut', cut)}</Text>}
      <Text type="supporting" color="secondary">
        <Link href={`/scans/${encodeURIComponent(data.scan_id)}`}>{t('online.scan', { number: data.scan_number })}</Link>
        {`, ${fmt.date(data.at)}`}
      </Text>
    </>
  )
}

export function RoutesPanel({ routes, ready }: { routes: RoutesView | null, ready: boolean }) {
  const { t } = useI18n()
  return (
    <Panel title={t('online.routesTitle')} help={t('online.routesHelp')} testId="routes">
      {routes && <Report data={routes} />}
      {!routes && ready && <Text as="p" display="block" color="secondary">{t('online.routesWaiting')}</Text>}
      {!ready && (
        <Text as="p" display="block" color="secondary">
          {t(routes ? 'online.routesStopped' : 'online.routesInstall')}
          {' '}
          <Link href="/catalog">{t('online.routesCatalog')}</Link>
        </Text>
      )}
    </Panel>
  )
}
