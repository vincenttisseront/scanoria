// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Surveillance d'une application en ligne (1.6.2, T2) : réglage du test
// hebdomadaire en lecture seule, et écarts d'un test avec le précédent. Ce qui
// n'a pas pu être comparé est toujours dit.

import { useEffect, useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { Item } from '@astryxdesign/core/Item'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Selector } from '@astryxdesign/core/Selector'
import { Skeleton } from '@astryxdesign/core/Skeleton'
import { Switch } from '@astryxdesign/core/Switch'
import { Text } from '@astryxdesign/core/Text'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import type { ChangeItem, Monitoring, MonitoringSettings, OnlineChanges, OnlineScan } from '#shared/online'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { useSession } from '../../lib/session'
import { useLiveQuery } from '../../lib/useLiveQuery'
import { ErrorAlert } from '../ErrorAlert'
import { FormDialog } from '../FormDialog'
import { Panel } from '../Panel'
import { SeverityBadge } from '../SeverityBadge'

const HOURS = Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, '0')}:00` }))
const hour = (h: number) => HOURS[h]?.label ?? String(h)

export function MonitoringPanel({ targetId, monitoring, onSaved }: { targetId: string, monitoring: Monitoring, onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const { api, can, errorMessage } = useSession()
  const showToast = useToast()
  const [form, setForm] = useState<MonitoringSettings | null>(null)
  const [saving, setSaving] = useState(false)
  const { enabled, hour_from: from, hour_to: to, reason } = monitoring
  const editable = can('operator') && (reason === null || reason === 'disabled')

  async function save() {
    if (!form) return
    setSaving(true)
    try {
      await api(`/api/applications/${encodeURIComponent(targetId)}/monitoring`, { method: 'PUT', body: form })
      setForm(null)
      showToast({ body: t('online.monitorSaved') })
      await onSaved()
    }
    catch (err) {
      showToast({ type: 'error', body: errorMessage(err) })
    }
    finally {
      setSaving(false)
    }
  }

  return (
    <Panel
      title={t('online.monitorTitle')}
      help={t('online.monitorHelp')}
      testId="monitoring"
      actions={editable ? <Button label={t('online.monitorEdit')} size="sm" variant="ghost" onClick={() => setForm({ enabled, hour_from: from, hour_to: to })} /> : undefined}
    >
      {reason
        ? <Text as="p" display="block" color="secondary">{t(`online.monitorReasons.${reason}`)}</Text>
        : (
            <MetadataList columns="multi">
              <MetadataListItem label={t('online.monitorEvery')}>{t('online.monitorWeekly')}</MetadataListItem>
              <MetadataListItem label={t('online.monitorWindow')}>{from === to ? t('online.monitorAnyTime') : t('online.monitorBetween', { from: hour(from), to: hour(to) })}</MetadataListItem>
              <MetadataListItem label={t('online.monitorNext')}>{monitoring.next_at ? fmt.date(monitoring.next_at) : ''}</MetadataListItem>
            </MetadataList>
          )}
      <FormDialog
        isOpen={form !== null}
        onOpenChange={open => !open && setForm(null)}
        title={t('online.monitorEditTitle')}
        submitLabel={t('common.save')}
        isLoading={saving}
        onSubmit={() => void save()}
        testId="monitoring-dialog"
      >
        <Switch label={t('online.monitorEnabled')} value={form?.enabled ?? enabled} onChange={v => setForm(f => f && { ...f, enabled: v })} />
        <Selector label={t('online.monitorFrom')} options={HOURS} value={String(form?.hour_from ?? from)} isDisabled={!form?.enabled} onChange={v => setForm(f => f && { ...f, hour_from: Number(v) })} />
        <Selector label={t('online.monitorTo')} options={HOURS} value={String(form?.hour_to ?? to)} isDisabled={!form?.enabled} onChange={v => setForm(f => f && { ...f, hour_to: Number(v) })} />
        <Text type="supporting" color="secondary">{t('online.monitorHours')}</Text>
      </FormDialog>
    </Panel>
  )
}

function ChangeList({ title, items, total, testId }: { title: string, items: ChangeItem[], total: number, testId: string }) {
  const { tn } = useI18n()
  if (!items.length) return null
  return (
    <VStack gap={1} data-testid={testId}>
      <Text weight="medium">{title}</Text>
      <VStack as="ul" gap={0}>
        {items.map(f => (
          <Item
            key={f.id}
            as="li"
            href={`/findings?finding=${encodeURIComponent(f.id)}`}
            label={f.title}
            description={[f.tool, f.path].filter(Boolean).join(' · ')}
            endContent={<SeverityBadge severity={f.severity} />}
          />
        ))}
      </VStack>
      {total > items.length && <Text type="supporting" color="secondary">{tn('online.changesMore', total - items.length)}</Text>}
    </VStack>
  )
}

function Changes({ changes }: { changes: OnlineChanges }) {
  const { t } = useI18n()
  const partial = changes.compared.filter(m => !m.complete).map(m => m.module_id)
  const names = (reason: string) => changes.not_compared.filter(m => m.reason === reason).map(m => m.module_id).join(', ')
  return (
    <VStack gap={4}>
      <ChangeList title={t('online.changesNew')} items={changes.introduced} total={changes.introduced_total} testId="changes-new" />
      <ChangeList title={t('online.changesGone')} items={changes.gone} total={changes.gone_total} testId="changes-gone" />
      {changes.compared.length > 0 && !changes.introduced_total && !changes.gone_total && <Text as="p" display="block">{t('online.changesNone')}</Text>}
      {partial.length > 0 && <Text type="supporting" color="secondary">{t('online.changesPartial', { modules: partial.join(', ') })}</Text>}
      {names('not-reached') && <Text type="supporting" color="secondary">{t('online.changesNotReached', { modules: names('not-reached') })}</Text>}
      {names('first-test') && <Text type="supporting" color="secondary">{t('online.changesFirst', { modules: names('first-test') })}</Text>}
      {!changes.compared.length && !changes.not_compared.length && <Text as="p" display="block" color="secondary">{t('online.accessNone')}</Text>}
    </VStack>
  )
}

/** Écarts du dernier test terminé, ou d'un test choisi dans l'historique. */
export function ChangesPanel({ targetId, scans }: { targetId: string, scans: OnlineScan[] }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const done = scans.filter(s => s.status === 'done' && !s.targeted)
  const [chosen, setChosen] = useState<string | null>(null)
  const current = done.find(s => s.id === chosen) ?? done[0]
  useEffect(() => setChosen(null), [targetId])
  const query = useLiveQuery<OnlineChanges>(
    current ? `/api/applications/${encodeURIComponent(targetId)}/changes?scan_id=${encodeURIComponent(current.id)}` : null)
  const changes = query.data?.scan_id === current?.id ? query.data : null
  return (
    <Panel title={t('online.changesTitle')} help={t('online.changesHelp')} testId="changes">
      {!current && <Text as="p" display="block" color="secondary">{t('online.stateHelp.never')}</Text>}
      {current && done.length > 1 && (
        <Selector
          label={t('online.changesOf')}
          value={current.id}
          options={done.map(s => ({ value: s.id, label: `${t('online.scan', { number: s.number })} · ${fmt.date(s.finished_at ?? s.queued_at)}` }))}
          onChange={v => setChosen(v)}
        />
      )}
      {current && !changes && (query.failed ? <ErrorAlert title={t('online.changesFailed')} /> : <Skeleton height={80} />)}
      {changes && <Changes changes={changes} />}
    </Panel>
  )
}

/** Marque des tests lancés par la surveillance, dans l'historique. */
export function MonitoredBadge() {
  const { t } = useI18n()
  return <Badge variant="neutral" label={t('online.monitored')} />
}
