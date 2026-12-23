// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Journal d'audit : liste paginée et filtrable ; la date de chaque ligne ouvre
// le détail dans un panneau latéral. Rôle operator minimum.

import { useCallback, useEffect, useState, type MouseEvent } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { CodeBlock } from '@astryxdesign/core/CodeBlock'
import { DialogHeader } from '@astryxdesign/core/Dialog'
import { Drawer } from '@astryxdesign/core/Drawer'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Pagination } from '@astryxdesign/core/Pagination'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { VStack } from '@astryxdesign/core/VStack'
import { RefreshCw } from 'lucide-react'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { PageFrame } from '../shell/PageFrame'

export type AuditRow = {
  id: string
  occurred_at: string
  actor_user_id: string | null
  actor_username: string | null
  actor_type: 'user' | 'system' | 'anonymous'
  actor_ip: string | null
  action: string
  target_type: string | null
  target_id: string | null
  outcome: 'success' | 'failure' | 'denied'
  request_id: string | null
  details: Record<string, unknown>
}

export const PAGE = 50
type Outcome = 'all' | AuditRow['outcome']

/** Paramètres de la requête : seules les valeurs bien formées sont envoyées. */
export function auditQuery(page: number, filters: { action: string, actor: string, outcome: Outcome }) {
  const query: Record<string, string | number> = { limit: PAGE, offset: (page - 1) * PAGE }
  const action = filters.action.trim().toLowerCase()
  const actor = filters.actor.trim().toLowerCase()
  if (/^[a-z0-9.-]+$/.test(action)) query.action = action
  if (/^[a-z0-9._-]+$/.test(actor)) query.actor = actor
  if (filters.outcome !== 'all') query.outcome = filters.outcome
  return query
}

const OUTCOME_VARIANT = { success: 'success', denied: 'warning', failure: 'error' } as const

export default function AuditPage() {
  const { t, te } = useI18n()
  const { api, errorMessage } = useSession()
  const fmt = useFormat()

  const [page, setPage] = useState(1)
  const [action, setAction] = useState('')
  const [actor, setActor] = useState('')
  const [outcome, setOutcome] = useState<Outcome>('all')
  const [applied, setApplied] = useState({ action: '', actor: '', outcome: 'all' as Outcome })
  const [items, setItems] = useState<AuditRow[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [selected, setSelected] = useState<AuditRow | null>(null)

  // Filtres appliqués après une courte pause de saisie, retour en page 1.
  useEffect(() => {
    const timer = setTimeout(() => {
      // Même valeurs : on garde l'objet, pour ne pas relancer la requête.
      setApplied(prev => (prev.action === action && prev.actor === actor && prev.outcome === outcome ? prev : { action, actor, outcome }))
      setPage(1)
    }, 300)
    return () => clearTimeout(timer)
  }, [action, actor, outcome])

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true)
    try {
      const res = await api<{ items: AuditRow[], total: number }>('/api/audit', { query: auditQuery(page, applied), signal })
      setItems(res.items)
      setTotal(res.total)
      setLoadError('')
    }
    catch (err) {
      if ((err as Error)?.name !== 'AbortError') setLoadError(errorMessage(err))
    }
    finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [api, errorMessage, page, applied])

  useEffect(() => {
    const ctrl = new AbortController()
    void load(ctrl.signal)
    return () => ctrl.abort()
  }, [load])

  const actorLabel = (r: AuditRow) => r.actor_username ?? (te(`audit.actorTypes.${r.actor_type}`) ? t(`audit.actorTypes.${r.actor_type}`) : r.actor_type)
  const outcomeBadge = (o: AuditRow['outcome']) => <Badge variant={OUTCOME_VARIANT[o]} label={t(`audit.outcomes.${o}`)} />

  const onTableClick = (e: MouseEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement
    if (target.closest('button, a, input')) return
    const row = target.closest('tbody tr')
    if (!row?.parentElement) return
    const index = Array.prototype.indexOf.call(row.parentElement.children, row)
    if (items[index]) setSelected(items[index])
  }

  const columns: TableColumn<AuditRow>[] = [
    {
      key: 'occurred_at',
      header: t('audit.date'),
      renderCell: r => <Button label={fmt.date(r.occurred_at)} variant="ghost" size="sm" onClick={() => setSelected(r)} />,
    },
    { key: 'actor', header: t('audit.actor'), renderCell: r => <Text>{actorLabel(r)}</Text> },
    { key: 'action', header: t('audit.action'), renderCell: r => <Text type="code">{r.action}</Text> },
    { key: 'target', header: t('audit.target'), renderCell: r => <Text>{r.target_type ? `${r.target_type}:${r.target_id ?? ''}` : '—'}</Text> },
    { key: 'outcome', header: t('audit.outcome'), renderCell: r => outcomeBadge(r.outcome) },
  ]

  return (
    <PageFrame
      title={t('audit.title')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={loading} onClick={() => void load()} />}
    >
      {loadError && <Banner status="error" collapsible={false} title={loadError} />}

      <Panel>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <TextInput label={t('audit.filterAction')} value={action} onChange={setAction} placeholder="auth." startIcon="search" width={224} />
          <TextInput label={t('audit.filterActor')} value={actor} onChange={setActor} width={224} />
          <Selector
            label={t('audit.filterOutcome')}
            value={outcome}
            width={176}
            options={[
              { value: 'all', label: t('audit.allOutcomes') },
              { value: 'success', label: t('audit.outcomes.success') },
              { value: 'failure', label: t('audit.outcomes.failure') },
              { value: 'denied', label: t('audit.outcomes.denied') },
            ]}
            onChange={v => setOutcome((v ?? 'all') as Outcome)}
          />
        </HStack>

        <VStack gap={2}>
          <Text type="supporting" color="secondary">{`${t('audit.total', { total })} · ${t('audit.clickHint')}`}</Text>
          {/* Une ligne cliquable ouvre le détail ; le bouton de la date garde l'accès au clavier. */}
          <div onClick={onTableClick}>
            <Table
              data={items}
              columns={columns}
              idKey="id"
              hasHover
              emptyState={loading ? <Spinner label={t('app.loading')} /> : <EmptyState title={t('common.none')} isCompact />}
              data-testid="audit-table"
            />
          </div>
          {total > PAGE && (
            <HStack hAlign="end">
              <Pagination page={page} onChange={setPage} totalItems={total} pageSize={PAGE} label={t('audit.title')} />
            </HStack>
          )}
        </VStack>
      </Panel>

      <Drawer isOpen={selected !== null} onOpenChange={open => !open && setSelected(null)} label={t('audit.detailTitle', { id: selected?.id ?? '' })} width={480} padding={4}>
        {selected && (
          <VStack gap={4} data-testid="audit-detail">
            <DialogHeader title={t('audit.detailTitle', { id: selected.id })} onOpenChange={open => !open && setSelected(null)} />
            <MetadataList>
              <MetadataListItem label={t('audit.date')}>
                <Text>{`${fmt.date(selected.occurred_at)} (${selected.occurred_at})`}</Text>
              </MetadataListItem>
              <MetadataListItem label={t('audit.actor')}>
                <Text>{`${actorLabel(selected)} · ${t(`audit.actorTypes.${selected.actor_type}`)}`}</Text>
              </MetadataListItem>
              {selected.actor_ip && <MetadataListItem label={t('audit.ip')}><Text type="code">{selected.actor_ip}</Text></MetadataListItem>}
              <MetadataListItem label={t('audit.action')}><Text type="code">{selected.action}</Text></MetadataListItem>
              <MetadataListItem label={t('audit.outcome')}>{outcomeBadge(selected.outcome)}</MetadataListItem>
              {selected.target_type && (
                <MetadataListItem label={t('audit.target')}><Text type="code">{`${selected.target_type}:${selected.target_id ?? ''}`}</Text></MetadataListItem>
              )}
              {selected.request_id && <MetadataListItem label={t('audit.requestId')}><Text type="code">{selected.request_id}</Text></MetadataListItem>}
            </MetadataList>
            <CodeBlock title={t('audit.rawDetails')} code={JSON.stringify(selected.details ?? {}, null, 2)} language="json" width="100%" maxHeight="50vh" isWrapped />
          </VStack>
        )}
      </Drawer>
    </PageFrame>
  )
}
