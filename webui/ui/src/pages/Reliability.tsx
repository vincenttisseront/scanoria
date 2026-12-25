// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Fiabilité des règles (1.5.0, Q9) : ce que valent les outils et leurs règles
// d'après les jugements des personnes, par projet ou pour toute l'appliance.
// Une règle qui se trompe presque toujours est signalée, avec deux remèdes :
// une règle de tri limitée au dossier de ses faux positifs (F4, simulée sur sa
// page), ou une mise de côté (elle quitte « À corriger », jamais le verdict).

import { useEffect, useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { DialogHeader } from '@astryxdesign/core/Dialog'
import { Drawer } from '@astryxdesign/core/Drawer'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Pagination } from '@astryxdesign/core/Pagination'
import { SegmentedControl, SegmentedControlItem } from '@astryxdesign/core/SegmentedControl'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { VStack } from '@astryxdesign/core/VStack'
import { RefreshCw } from 'lucide-react'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { FormDialog } from '../components/FormDialog'
import { Panel } from '../components/Panel'
import { SegmentBar } from '../components/viz'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'

export type State = 'noisy' | 'mixed' | 'reliable' | 'learning'
type Measured = { real: number, false_positive: number, open: number, state: State }
export type ToolRow = Measured & { tool: string }
export type RuleRow = Measured & {
  tool: string
  rule_id: string
  title: string
  category: string
  bulk_false_positive: number
  projects: number
  last_judged_at: string | null
  demotion_id: string | null
}
export type Demotion = {
  id: string
  project_id: string | null
  project_name: string | null
  tool: string
  rule_id: string
  reason: string
  expires_on: string
  created_by: string | null
  created_at: string
}
export type Reliability = { min_judged: number, tools: ToolRow[], rules: RuleRow[], demotions: Demotion[], truncated: boolean }
type Judgement = { id: string, project_name: string, title: string, path: string | null, start_line: number | null, label: 'real' | 'false-positive', reason: string | null, by: string | null, at: string }
type Detail = { items: Judgement[], false_positive_dir: string | null }

const ALL = 'all'
export const PAGE = 25
const DURATIONS = [30, 90, 180] as const
const STATE_VARIANT = { noisy: 'error', mixed: 'warning', reliable: 'success', learning: 'neutral' } as const
type Filter = 'all' | State

export function isoDay(days: number, now = Date.now()): string {
  return new Date(now + days * 86_400_000).toISOString().slice(0, 10)
}

/** Règles affichées : état, puis texte libre sur l'outil, l'identifiant et le titre ; les plus bruyantes d'abord. */
export function visibleRules(rules: RuleRow[], filter: Filter, search: string): RuleRow[] {
  const q = search.trim().toLowerCase()
  const rate = (r: RuleRow) => (r.state === 'learning' ? -1 : r.false_positive / (r.real + r.false_positive))
  return rules
    .filter(r => (filter === 'all' || r.state === filter) && (!q || `${r.tool} ${r.rule_id} ${r.title}`.toLowerCase().includes(q)))
    .sort((a, b) => rate(b) - rate(a) || (b.real + b.false_positive) - (a.real + a.false_positive) || a.rule_id.localeCompare(b.rule_id))
}

/** Création pré-remplie d'une règle de tri (F4) : la simulation et l'enregistrement restent sur sa page. */
export function triageRuleHref(rule: { tool: string, rule_id: string }, path: string, projectId: string, reason: string): string {
  const q = new URLSearchParams({ tool: rule.tool, rule: rule.rule_id, path, action: 'false-positive', reason })
  if (projectId !== ALL) q.set('project_id', projectId)
  return `/findings/rules?${q}`
}

export default function ReliabilityPage() {
  const { t, tn } = useI18n()
  const { api, can, errorMessage } = useSession()
  const fmt = useFormat()
  const toast = useToast()
  const hasRoomForTables = useMediaQuery('(min-width: 768px)')
  const [projectId, setProjectId] = useState(ALL)
  const [filter, setFilter] = useState<Filter>('all')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<RuleRow | null>(null)
  const [demoting, setDemoting] = useState<RuleRow | null>(null)
  const [revoking, setRevoking] = useState<Demotion | null>(null)
  const [isRevoking, setIsRevoking] = useState(false)

  const projects = useQuery('projects', signal => api<{ projects: { project_id: string, project_name: string }[] }>('/api/findings/summary', { signal }))
  const scope = projectId === ALL ? undefined : projectId
  const measure = useQuery(projectId, signal => api<Reliability>('/api/rule-reliability', { query: { project_id: scope }, signal }))
  const data = measure.data

  useEffect(() => setPage(1), [filter, search, projectId])

  const canRevoke = (d: Demotion) => can('operator') && (d.project_id !== null || can('admin'))
  async function revoke() {
    if (!revoking) return
    setIsRevoking(true)
    try {
      await api(`/api/rule-reliability/demotions/${revoking.id}`, { method: 'DELETE' })
      toast({ body: t('reliability.demotions.revoked') })
      setRevoking(null)
      await measure.reload()
    }
    catch (err) {
      toast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setIsRevoking(false)
    }
  }

  const judged = (r: Measured) => {
    const real = tn('reliability.realCount', r.real)
    const fp = tn('reliability.fpCount', r.false_positive)
    return (
      <VStack gap={1}>
        <SegmentBar
          label={`${real}, ${fp}`}
          segments={[
            { key: 'real', value: r.real, color: 'var(--color-success)', label: real },
            { key: 'false-positive', value: r.false_positive, color: 'var(--color-error)', label: fp },
          ]}
        />
        <Text type="supporting" color="secondary">{`${real}, ${fp}`}</Text>
      </VStack>
    )
  }
  const stateBadge = (s: State) => <Badge variant={STATE_VARIANT[s]} label={t(`reliability.states.${s}`)} />

  const toolColumns: TableColumn<ToolRow>[] = [
    { key: 'tool', header: t('reliability.tool'), renderCell: r => <Text type="code">{r.tool}</Text> },
    { key: 'judged', header: t('reliability.judged'), renderCell: judged },
    { key: 'open', header: t('reliability.open'), align: 'end', renderCell: r => <Text>{fmt.count(r.open)}</Text> },
    { key: 'state', header: t('reliability.state'), renderCell: r => stateBadge(r.state) },
  ]
  const ruleName = (r: RuleRow) => (
    <VStack gap={0}>
      <Text maxLines={2}>{r.title}</Text>
      <Text type="supporting" color="secondary" maxLines={1}>{`${r.tool} · ${r.rule_id}`}</Text>
    </VStack>
  )
  const ruleBadges = (r: RuleRow) => (
    <HStack gap={1} wrap="wrap">
      {stateBadge(r.state)}
      {r.demotion_id && <Badge variant="neutral" label={t('reliability.demotions.badge')} />}
    </HStack>
  )
  const reviewButton = (r: RuleRow) => <Button label={t('reliability.review')} variant="ghost" size="sm" onClick={() => setSelected(r)} data-testid={`review-${r.rule_id}`} />
  const openCount = (r: Measured) => <Text type="supporting" color="secondary">{tn('reliability.openCount', r.open)}</Text>
  const ruleColumns: TableColumn<RuleRow>[] = [
    { key: 'rule', header: t('reliability.rule'), renderCell: ruleName },
    { key: 'judged', header: t('reliability.judged'), renderCell: judged },
    { key: 'open', header: t('reliability.open'), align: 'end', renderCell: r => <Text>{fmt.count(r.open)}</Text> },
    { key: 'state', header: t('reliability.state'), renderCell: ruleBadges },
    { key: 'action', header: '', align: 'end', renderCell: reviewButton },
  ]

  const rules = visibleRules(data?.rules ?? [], filter, search)
  const shown = rules.slice((page - 1) * PAGE, page * PAGE)
  const filters = (['all', 'noisy', 'mixed', 'reliable', 'learning'] as const).map(s => ({ value: s, label: t(s === 'all' ? 'reliability.allStates' : `reliability.states.${s}`) }))
  const noisy = (data?.rules ?? []).filter(r => r.state === 'noisy' && !r.demotion_id && r.open > 0)
  const noisyOpen = noisy.reduce((n, r) => n + r.open, 0)

  return (
    <PageFrame
      title={t('reliability.title')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={measure.status === 'pending' && !!data} onClick={() => void measure.reload()} />}
    >
      <Text as="p" display="block" color="secondary">{t('reliability.help', { min: data?.min_judged ?? 5 })}</Text>
      <Selector
        label={t('findings.filters.project')}
        value={projectId}
        width={280}
        options={[{ value: ALL, label: t('triage.rules.allProjects') }, ...(projects.data?.projects ?? []).map(p => ({ value: p.project_id, label: p.project_name }))]}
        onChange={v => setProjectId(v ?? ALL)}
      />
      {measure.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(measure.error)} />}
      {!data && measure.status === 'pending' && <Spinner label={t('app.loading')} />}

      {data && !data.tools.length && !data.rules.length && (
        <Panel testId="reliability-empty">
          <EmptyState title={t('reliability.empty.title')} description={t('reliability.empty.help')} headingLevel={2} actions={<Button label={t('findings.title')} href="/findings" />} />
        </Panel>
      )}

      {data && (data.tools.length > 0 || data.rules.length > 0) && (
        <>
          {noisy.length > 0 && (
            <Banner
              status="warning"
              collapsible={false}
              title={tn('reliability.noisyTitle', noisy.length)}
              description={tn('reliability.noisyHelp', noisyOpen)}
              data-testid="reliability-noisy"
            />
          )}
          <Panel title={t('reliability.byTool')} help={t('reliability.byToolHelp')}>
            {hasRoomForTables
              ? <Table data={data.tools} columns={toolColumns} idKey="tool" density="compact" data-testid="reliability-tools" />
              : data.tools.map(r => (
                  <VStack key={r.tool} gap={2}>
                    <HStack gap={2} hAlign="between" vAlign="center">
                      <Text type="code">{r.tool}</Text>
                      {stateBadge(r.state)}
                    </HStack>
                    {judged(r)}
                    {openCount(r)}
                  </VStack>
                ))}
          </Panel>
          <Panel title={t('reliability.byRule')} help={t('reliability.byRuleHelp')}>
            <HStack gap={3} vAlign="end" wrap="wrap">
              <TextInput label={t('reliability.search')} value={search} onChange={setSearch} startIcon="search" width={280} />
              {hasRoomForTables
                ? (
                    <SegmentedControl label={t('reliability.state')} value={filter} onChange={v => setFilter(v as Filter)}>
                      {filters.map(f => <SegmentedControlItem key={f.value} value={f.value} label={f.label} />)}
                    </SegmentedControl>
                  )
                : <Selector label={t('reliability.state')} value={filter} width={280} options={filters} onChange={v => setFilter((v ?? 'all') as Filter)} />}
            </HStack>
            {hasRoomForTables
              ? (
                  <Table
                    data={shown}
                    columns={ruleColumns}
                    idKey={r => `${r.tool}:${r.rule_id}`}
                    emptyState={<EmptyState title={t('common.none')} isCompact />}
                    data-testid="reliability-rules"
                  />
                )
              : shown.map(r => (
                  <VStack key={`${r.tool}:${r.rule_id}`} gap={2}>
                    {ruleName(r)}
                    {judged(r)}
                    <HStack gap={2} hAlign="between" vAlign="center">
                      <HStack gap={2} vAlign="center">
                        {ruleBadges(r)}
                        {openCount(r)}
                      </HStack>
                      {reviewButton(r)}
                    </HStack>
                  </VStack>
                ))}
            {!hasRoomForTables && !shown.length && <EmptyState title={t('common.none')} isCompact />}
            {data.truncated && <Text type="supporting" color="secondary">{t('reliability.truncated', { count: data.rules.length })}</Text>}
            {rules.length > PAGE && (
              <HStack hAlign="end">
                <Pagination page={page} onChange={setPage} totalItems={rules.length} pageSize={PAGE} label={t('reliability.byRule')} />
              </HStack>
            )}
          </Panel>
        </>
      )}

      {data && data.demotions.length > 0 && (
        <Panel title={t('reliability.demotions.title')} help={t('reliability.demotions.help')} testId="reliability-demotions">
          <VStack gap={2}>
            {data.demotions.map(d => (
              <Item
                key={d.id}
                label={`${d.tool} · ${d.rule_id}`}
                description={`${d.reason} · ${t('reliability.demotions.meta', { scope: d.project_name ?? t('triage.rules.global'), until: d.expires_on, user: d.created_by ?? '—' })}`}
                endContent={canRevoke(d) ? <Button label={t('reliability.demotions.revoke')} variant="ghost" size="sm" onClick={() => setRevoking(d)} /> : undefined}
              />
            ))}
          </VStack>
        </Panel>
      )}

      <RuleDrawer
        rule={selected}
        projectId={projectId}
        onClose={() => setSelected(null)}
        onDemote={(r) => {
          setSelected(null)
          setDemoting(r)
        }}
      />
      {demoting && (
        <DemoteDialog
          rule={demoting}
          projectId={projectId}
          projectName={projects.data?.projects.find(p => p.project_id === projectId)?.project_name ?? null}
          onClose={() => setDemoting(null)}
          onSaved={async () => {
            setDemoting(null)
            await measure.reload()
          }}
        />
      )}
      <ConfirmDialog
        isOpen={revoking !== null}
        onOpenChange={open => !open && setRevoking(null)}
        title={t('reliability.demotions.revokeTitle')}
        body={t('reliability.demotions.revokeBody', { rule: revoking?.rule_id ?? '' })}
        confirmLabel={t('reliability.demotions.revoke')}
        isLoading={isRevoking}
        onConfirm={() => void revoke()}
      />
    </PageFrame>
  )
}

function RuleDrawer({ rule, projectId, onClose, onDemote }: { rule: RuleRow | null, projectId: string, onClose: () => void, onDemote: (r: RuleRow) => void }) {
  const { t, tn } = useI18n()
  const { api, can, errorMessage } = useSession()
  const fmt = useFormat()
  const project = projectId === ALL ? undefined : projectId
  const detail = useQuery(rule && `${projectId}:${rule.tool}:${rule.rule_id}`, signal => api<Detail>('/api/rule-reliability/rule', { query: { tool: rule!.tool, rule_id: rule!.rule_id, project_id: project }, signal }))
  // Une réponse d'une autre règle, encore en mémoire pendant la lecture, n'est pas montrée.
  const d = detail.status === 'success' ? detail.data : null
  const canDemote = can('operator') && (projectId !== ALL || can('admin'))
  const dir = d?.false_positive_dir ?? null
  return (
    <Drawer isOpen={rule !== null} onOpenChange={open => !open && onClose()} label={t('reliability.detail')} width={520} padding={4}>
      {rule && (
        <VStack gap={4} data-testid="reliability-detail">
          <DialogHeader title={rule.title} onOpenChange={open => !open && onClose()} />
          <Text type="code">{`${rule.tool} · ${rule.rule_id}`}</Text>
          <Text as="p" display="block">{t(`reliability.explain.${rule.state}`, { fp: rule.false_positive, judged: rule.real + rule.false_positive })}</Text>
          {rule.bulk_false_positive > 0 && <Text as="p" display="block" color="secondary">{tn('reliability.bulk', rule.bulk_false_positive)}</Text>}

          {rule.state === 'noisy' && can('operator') && !rule.demotion_id && (
            <Panel title={t('reliability.remedies.title')}>
              {dir && (
                <VStack gap={2}>
                  <Text as="p" display="block">{t('reliability.remedies.pathHelp', { dir })}</Text>
                  <Button label={t('reliability.remedies.path')} href={triageRuleHref(rule, dir, projectId, t('reliability.remedies.reason', { fp: rule.false_positive, judged: rule.real + rule.false_positive }))} data-testid="remedy-path" />
                </VStack>
              )}
              <VStack gap={2}>
                <Text as="p" display="block">{t('reliability.remedies.demoteHelp')}</Text>
                {canDemote
                  ? <Button label={t('reliability.remedies.demote')} onClick={() => onDemote(rule)} data-testid="remedy-demote" />
                  : <Text type="supporting" color="secondary">{t('reliability.remedies.chooseProject')}</Text>}
              </VStack>
            </Panel>
          )}

          <Text weight="semibold">{t('reliability.judgements')}</Text>
          {detail.status === 'pending' && <Spinner label={t('app.loading')} />}
          {detail.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(detail.error)} />}
          {d && !d.items.length && <Text color="secondary">{t('common.none')}</Text>}
          {d?.items.map(j => (
            <Item
              key={j.id}
              label={j.path ? `${j.path}${j.start_line ? `:${j.start_line}` : ''}` : j.title}
              description={[j.project_name, j.reason, `${j.by ?? '—'}, ${fmt.ago(j.at)}`].filter(Boolean).join(' · ')}
              href={`/findings?finding=${j.id}`}
              endContent={<Badge variant={j.label === 'real' ? 'success' : 'error'} label={t(j.label === 'real' ? 'reliability.real' : 'reliability.fp')} />}
            />
          ))}
        </VStack>
      )}
    </Drawer>
  )
}

function DemoteDialog({ rule, projectId, projectName, onClose, onSaved }: { rule: RuleRow, projectId: string, projectName: string | null, onClose: () => void, onSaved: () => Promise<void> }) {
  const { t, tn } = useI18n()
  const { api, errorMessage } = useSession()
  const toast = useToast()
  const [reason, setReason] = useState(() => t('reliability.remedies.reason', { fp: rule.false_positive, judged: rule.real + rule.false_positive }))
  const [days, setDays] = useState('90')
  const [isSaving, setIsSaving] = useState(false)
  const scope = { project_id: projectId === ALL ? null : projectId, tool: rule.tool, rule_id: rule.rule_id }
  // L'effet est toujours calculé avant de pouvoir valider.
  const effect = useQuery('effect', signal => api<{ hidden: number, kept: number, projects: number }>('/api/rule-reliability/demotions/simulate', { method: 'POST', body: scope, signal }))
  async function save() {
    setIsSaving(true)
    try {
      await api('/api/rule-reliability/demotions', { method: 'POST', body: { ...scope, reason: reason.trim(), expires_on: isoDay(Number(days)) } })
      toast({ body: t('reliability.demotions.saved') })
      await onSaved()
    }
    catch (err) {
      toast({ body: errorMessage(err), type: 'error' })
      setIsSaving(false)
    }
  }
  return (
    <FormDialog
      isOpen
      onOpenChange={open => !open && onClose()}
      title={t('reliability.demotions.create')}
      submitLabel={t('reliability.remedies.demoteConfirm')}
      isLoading={isSaving}
      isSubmitDisabled={effect.status !== 'success' || reason.trim().length < 3}
      onSubmit={() => void save()}
      testId="demote-dialog"
    >
      <Text type="code">{`${rule.tool} · ${rule.rule_id}`}</Text>
      <Text as="p" display="block">{t('reliability.demotions.scope', { scope: projectName ?? t('triage.rules.global') })}</Text>
      {effect.status === 'pending' && <Spinner label={t('reliability.demotions.simulating')} />}
      {effect.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(effect.error)} />}
      {effect.status === 'success' && effect.data && (
        <Banner
          status="info"
          collapsible={false}
          title={tn('reliability.demotions.effect', effect.data.hidden)}
          description={effect.data.kept ? tn('reliability.demotions.kept', effect.data.kept) : t('reliability.demotions.verdict')}
          data-testid="demote-effect"
        />
      )}
      <TextArea label={t('findings.modal.reason')} rows={3} value={reason} maxLength={2000} onChange={setReason} />
      <Selector label={t('reliability.demotions.duration')} value={days} options={DURATIONS.map(d => ({ value: String(d), label: t('reliability.demotions.days', { count: d }) }))} onChange={v => setDays(v ?? '90')} />
    </FormDialog>
  )
}
