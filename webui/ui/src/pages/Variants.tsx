// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Variantes (1.6.10, Q3) : les défauts qu'une personne a confirmés et les endroits
// qui leur ressemblent, dans le même projet puis dans les autres (métadonnées
// seulement). Rien n'est confirmé sans une personne, qui choisit et valide.

import { useEffect, useState, type ReactNode } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { DialogHeader } from '@astryxdesign/core/Dialog'
import { Drawer } from '@astryxdesign/core/Drawer'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Pagination } from '@astryxdesign/core/Pagination'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { RefreshCw } from 'lucide-react'
import { useLocation } from 'react-router'
import type { Variant, VariantDetail, VariantKind, VariantSummary } from '#shared/variants'
import { FormDialog } from '../components/FormDialog'
import { Panel } from '../components/Panel'
import { SeverityBadge } from '../components/SeverityBadge'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'

const ALL = 'all'
export const PAGE = 20
const SHOWN = 25
const KIND_VARIANT: Record<VariantKind, 'error' | 'warning' | 'info' | 'neutral'> = { pattern: 'error', custom: 'info', weakness: 'warning', rule: 'neutral' }
const place = (v: { path: string | null, start_line: number | null, title: string }) => (v.path ? `${v.path}${v.start_line ? `:${v.start_line}` : ''}` : v.title)

export default function VariantsPage() {
  const { t, tn } = useI18n()
  const { api, errorMessage } = useSession()
  const params = new URLSearchParams(useLocation().search)
  const [projectId, setProjectId] = useState(params.get('project_id') ?? ALL)
  const [selected, setSelected] = useState<string | null>(params.get('finding'))
  const [page, setPage] = useState(1)
  const projects = useQuery('projects', signal => api<{ projects: { project_id: string, project_name: string }[] }>('/api/findings/summary', { signal }))
  const list = useQuery(projectId, signal => api<{ items: VariantSummary[], truncated: boolean }>('/api/variants', { query: { project_id: projectId === ALL ? undefined : projectId }, signal }))
  const items = list.data?.items ?? []
  const shown = items.slice((page - 1) * PAGE, page * PAGE)

  return (
    <PageFrame
      title={t('variants.title')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={list.status === 'pending' && !!list.data} onClick={() => void list.reload()} />}
    >
      <Text as="p" display="block" color="secondary">{t('variants.help')}</Text>
      <Selector
        label={t('findings.filters.project')}
        value={projectId}
        width={280}
        options={[{ value: ALL, label: t('triage.rules.allProjects') }, ...(projects.data?.projects ?? []).map(p => ({ value: p.project_id, label: p.project_name }))]}
        onChange={(v) => {
          setPage(1)
          setProjectId(v ?? ALL)
        }}
      />
      {list.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(list.error)} />}
      {!list.data && list.status === 'pending' && <Spinner label={t('app.loading')} />}
      {list.data && !items.length && (
        <Panel testId="variants-empty">
          <EmptyState title={t('variants.empty.title')} description={t('variants.empty.help')} headingLevel={2} actions={<Button label={t('findings.title')} href="/findings" />} />
        </Panel>
      )}
      {items.length > 0 && (
        <Panel title={t('variants.confirmed')} help={t('variants.confirmedHelp')}>
          <VStack gap={2} data-testid="variants-list">
            {shown.map((o) => {
              const count = o.same_project + o.other_projects
              return (
                <Item
                  key={o.id}
                  label={o.title}
                  description={`${o.project_name} · ${place(o)}`}
                  endContent={(
                    <HStack gap={2} vAlign="center">
                      {count > 0 && <Badge variant="warning" label={tn('variants.count', count)} />}
                      <Button label={t('variants.view')} variant="ghost" size="sm" onClick={() => setSelected(o.id)} data-testid={`variants-${o.id}`} />
                    </HStack>
                  )}
                />
              )
            })}
          </VStack>
          {list.data?.truncated && <Text type="supporting" color="secondary">{t('variants.truncated')}</Text>}
          {items.length > PAGE && (
            <HStack hAlign="end">
              <Pagination page={page} onChange={setPage} totalItems={items.length} pageSize={PAGE} label={t('variants.confirmed')} />
            </HStack>
          )}
        </Panel>
      )}
      <VariantDrawer id={selected} onClose={() => setSelected(null)} onChanged={() => void list.reload()} />
    </PageFrame>
  )
}

function VariantDrawer({ id, onClose, onChanged }: { id: string | null, onClose: () => void, onChanged: () => void }) {
  const { t, tn } = useI18n()
  const { api, can, errorMessage } = useSession()
  const fmt = useFormat()
  const isWide = useMediaQuery('(min-width: 768px)')
  const [picked, setPicked] = useState<string[]>([])
  const [confirming, setConfirming] = useState(false)
  const detail = useQuery(id, signal => api<VariantDetail>(`/api/variants/${id}`, { signal }))
  // Sans connecteur IA, aucune règle ne peut être proposée : la page le dit.
  const ai = useQuery(can('admin') && id ? 'ai' : null, signal => api<{ enabled: boolean }>('/api/ai/rules', { signal }))
  // La réponse d'un autre résultat, encore en mémoire pendant la lecture, n'est pas montrée.
  const d = detail.data?.origin.id === id ? detail.data : null
  useEffect(() => setPicked([]), [id])

  const badges = (v: Variant) => (
    <HStack gap={1} wrap="wrap">
      <SeverityBadge severity={v.severity} />
      <Badge variant={KIND_VARIANT[v.kind]} label={t(`variants.kinds.${v.kind}`)} />
    </HStack>
  )
  const row = (v: Variant, other: boolean) => (
    <HStack key={v.id} gap={2} vAlign="center">
      {can('operator') && (
        <CheckboxInput
          label={t('variants.pick', { place: place(v) })}
          isLabelHidden
          value={picked.includes(v.id)}
          onChange={on => setPicked(p => (on ? [...p, v.id] : p.filter(x => x !== v.id)))}
        />
      )}
      <div style={{ flex: 1, minWidth: 0 }}>
        <Item
          label={place(v)}
          description={[other ? v.project_name : null, `${v.tool} · ${v.rule_id}`].filter(Boolean).join(' · ')}
          href={`/findings?finding=${v.id}`}
          endContent={isWide ? badges(v) : undefined}
        />
        {!isWide && <div style={{ paddingInline: 8 }}>{badges(v)}</div>}
      </div>
    </HStack>
  )
  const group = (title: string, items: Variant[], other: boolean) => (
    <VStack gap={2} data-testid={other ? 'variants-others' : 'variants-same'}>
      <Text weight="semibold">{title}</Text>
      {other && <Text type="supporting" color="secondary">{t('variants.metadataOnly')}</Text>}
      {items.length ? <LongList items={items} render={v => row(v, other)} /> : <Text color="secondary">{t('variants.none')}</Text>}
    </VStack>
  )

  return (
    <>
      <Drawer isOpen={id !== null} onOpenChange={open => !open && onClose()} label={t('variants.detail')} width={620} padding={4}>
        {id && (
          <VStack gap={4} data-testid="variants-detail">
            <DialogHeader title={d?.origin.title ?? t('variants.detail')} onOpenChange={open => !open && onClose()} />
            {detail.status === 'pending' && !d && <Spinner label={t('app.loading')} />}
            {detail.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(detail.error)} />}
            {d && (
              <>
                <VStack gap={1}>
                  <Text type="code">{place(d.origin)}</Text>
                  <Text type="supporting" color="secondary">{t('variants.confirmedBy', { project: d.origin.project_name, user: d.origin.confirmed_by ?? '—', when: d.origin.confirmed_at ? fmt.ago(d.origin.confirmed_at) : '—' })}</Text>
                </VStack>
                {d.judged.false_positive > 0 && (
                  <Banner status="info" collapsible={false} title={tn('variants.judgedFalse', d.judged.false_positive)} description={t('variants.judgedHelp')} />
                )}
                {group(t('variants.sameProject', { project: d.origin.project_name }), d.same_project, false)}
                {group(t('variants.otherProjects'), d.other_projects, true)}
                {d.truncated && <Text type="supporting" color="secondary">{t('variants.truncated')}</Text>}
                {picked.length > 0 && <Button label={tn('variants.confirmSelection', picked.length)} variant="primary" onClick={() => setConfirming(true)} data-testid="variants-confirm" />}
                {(d.rules.length > 0 || can('admin')) && (
                  <Panel title={t('variants.rule.title')} help={t('variants.rule.help')} testId="variants-rule">
                    {d.rules.map(r => (
                      <Item
                        key={`${r.ruleset_id}:${r.rule_id}`}
                        label={r.rule_id}
                        description={`${t('variants.rule.kept', { name: r.name, version: r.version })} · ${r.active ? tn('variants.rule.open', r.open) : t('variants.rule.inactive')}`}
                        href="/rulesets"
                      />
                    ))}
                    {can('admin') && ai.data && (ai.data.enabled
                      ? <Button label={t('variants.rule.propose')} href={`/findings?finding=${d.origin.id}`} />
                      : (
                          <VStack gap={2}>
                            <Text type="supporting" color="secondary">{t('variants.rule.noAi')}</Text>
                            <Button label={t('variants.rule.rulesets')} variant="ghost" size="sm" href="/rulesets" />
                          </VStack>
                        ))}
                  </Panel>
                )}
              </>
            )}
          </VStack>
        )}
      </Drawer>
      {confirming && d && (
        <ConfirmVariants
          origin={place(d.origin)}
          ids={picked}
          onClose={() => setConfirming(false)}
          onDone={(left) => {
            setConfirming(false)
            setPicked(left)
            void detail.reload()
            onChanged()
          }}
        />
      )}
    </>
  )
}

function LongList<T>({ items, render }: { items: T[], render: (x: T) => ReactNode }) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  return (
    <>
      {(all ? items : items.slice(0, SHOWN)).map(render)}
      {!all && items.length > SHOWN && <Button label={t('variants.more', { count: items.length - SHOWN })} variant="ghost" size="sm" onClick={() => setAll(true)} />}
    </>
  )
}

/** Un appel par résultat, comme un tri à la main : chacun a sa ligne d'audit. */
function ConfirmVariants({ origin, ids, onClose, onDone }: { origin: string, ids: string[], onClose: () => void, onDone: (left: string[]) => void }) {
  const { t, tn } = useI18n()
  const { api, errorMessage } = useSession()
  const toast = useToast()
  const [reason, setReason] = useState(() => t('variants.reason', { place: origin }))
  const [isSaving, setIsSaving] = useState(false)
  async function save() {
    setIsSaving(true)
    const left = [...ids]
    try {
      for (const id of ids) {
        await api(`/api/findings/${id}/status`, { method: 'POST', body: { status: 'confirmed', reason: reason.trim() } })
        left.shift()
      }
      toast({ body: tn('variants.confirmedDone', ids.length) })
    }
    catch (err) {
      toast({ body: `${tn('variants.confirmedDone', ids.length - left.length)} ${errorMessage(err)}`, type: 'error' })
    }
    onDone(left)
  }
  return (
    <FormDialog
      isOpen
      onOpenChange={open => !open && !isSaving && onClose()}
      title={tn('variants.confirmSelection', ids.length)}
      submitLabel={t('variants.confirmLabel')}
      isLoading={isSaving}
      isSubmitDisabled={reason.trim().length < 3}
      onSubmit={() => void save()}
      testId="variants-dialog"
    >
      <Text as="p" display="block">{t('variants.confirmBody')}</Text>
      <TextArea label={t('findings.modal.reason')} rows={3} value={reason} maxLength={2000} onChange={setReason} />
    </FormDialog>
  )
}
