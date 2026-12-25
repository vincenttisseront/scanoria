// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Applications en ligne (1.6.0, T1) : une ligne par application déclarée, avec
// ce que son dernier test a réellement atteint et ce qui reste à corriger.

import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Skeleton } from '@astryxdesign/core/Skeleton'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { Globe, RefreshCw } from 'lucide-react'
import type { OnlineApplication } from '#shared/online'
import { ErrorAlert } from '../components/ErrorAlert'
import { AccessBadge, OpenFindings, shownState } from '../components/online/access'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useLiveQuery } from '../lib/useLiveQuery'
import { PageFrame } from '../shell/PageFrame'

function ApplicationRow({ app }: { app: OnlineApplication }) {
  const { t, te } = useI18n()
  const fmt = useFormat()
  const targetState = `online.targetStates.${app.state}`
  const last = app.last_scan
  return (
    <Item
      as="li"
      href={`/applications/${encodeURIComponent(app.id)}`}
      label={app.name}
      labelLines={1}
      align="start"
      data-testid={`application-${app.id}`}
      description={(
        <VStack gap={2}>
          <Text type="supporting" color="secondary" wordBreak="break-all">
            {[app.url, t(`online.kinds.${app.kind}`), last && t('online.lastTest', { ago: fmt.ago(last.finished_at ?? last.queued_at) })].filter(Boolean).join(' · ')}
          </Text>
          <OpenFindings counts={app.findings} partial={app.findings_partial} />
          {app.findings_at && app.findings_scan_id !== last?.id && (
            <Text type="supporting" color="secondary">{t('online.findingsFrom', { date: fmt.date(app.findings_at) })}</Text>
          )}
        </VStack>
      )}
      endContent={(
        <HStack gap={1} wrap="wrap" hAlign="end">
          {app.running && <Badge variant="info" label={t('online.running')} />}
          {te(targetState) && <Badge variant="neutral" label={t(targetState)} />}
          <AccessBadge state={shownState(app)} />
        </HStack>
      )}
    />
  )
}

export default function ApplicationsPage() {
  const { t } = useI18n()
  const session = useSession()
  const list = useLiveQuery<{ items: OnlineApplication[] }>('/api/applications')
  const items = list.data?.items
  return (
    <PageFrame
      title={t('online.title')}
      actions={(
        <>
          <IconButton label={t('online.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={list.loading} onClick={() => void list.reload()} />
          {session.can('operator') && <Button label={t('online.declare')} href="/system/dast" size="sm" />}
        </>
      )}
    >
      {list.failed && <ErrorAlert code="network" title={t('online.loadFailed')} />}
      {!items && !list.failed && <Skeleton height={240} />}
      {items && (
        <Panel help={t('online.help')} testId="applications">
          {items.length
            ? <VStack as="ul" gap={0}>{items.map(a => <ApplicationRow key={a.id} app={a} />)}</VStack>
            : (
                <EmptyState
                  icon={<Icon icon={Globe} />}
                  title={t('online.empty')}
                  description={t('online.emptyHelp')}
                  actions={session.can('admin') ? <Button label={t('online.emptyAction')} href="/system/dast" variant="primary" /> : undefined}
                />
              )}
        </Panel>
      )}
    </PageFrame>
  )
}
