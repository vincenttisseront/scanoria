// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contre-expertises (1.6.12, Q8) : les résultats ouverts que l'IA a tenté de
// réfuter puis de prouver, les désaccords d'abord. La page ne décide rien : le
// statut se change sur la fiche du résultat.

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Pagination } from '@astryxdesign/core/Pagination'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { RefreshCw } from 'lucide-react'
import { COUNTER_CONCLUSIONS, type CounterConclusion, type CounterReviewList, type CounterReviewRow } from '#shared/counter-review'
import { Panel } from '../components/Panel'
import { SeverityBadge } from '../components/SeverityBadge'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'

const ALL = 'all'
const PAGE = 20
const COLORS: Record<CounterConclusion, 'warning' | 'error' | 'success'> = { 'check': 'warning', 'likely-real': 'error', 'likely-false-positive': 'success' }

export default function CounterReviewPage() {
  const { t } = useI18n()
  const { api, errorMessage } = useSession()
  const [projectId, setProjectId] = useState(ALL)
  const [conclusion, setConclusion] = useState<CounterConclusion | typeof ALL>(ALL)
  const [page, setPage] = useState(1)
  const projects = useQuery('projects', signal => api<{ projects: { project_id: string, project_name: string }[] }>('/api/findings/summary', { signal }))
  const list = useQuery(`${projectId}:${conclusion}:${page}`, signal => api<CounterReviewList>('/api/ai/counter-reviews', {
    query: { project_id: projectId === ALL ? undefined : projectId, conclusion: conclusion === ALL ? undefined : conclusion, limit: PAGE, offset: (page - 1) * PAGE }, signal,
  }))
  const d = list.data
  const all = d ? COUNTER_CONCLUSIONS.reduce((n, c) => n + d.counts[c], 0) : 0

  return (
    <PageFrame
      title={t('ai.counter.open')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={list.status === 'pending' && !!d} onClick={() => void list.reload()} />}
    >
      <Text as="p" display="block" color="secondary">{t('ai.counter.help')}</Text>
      {list.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(list.error)} />}
      {!d && list.status === 'pending' && <Spinner label={t('app.loading')} />}
      {d && !d.enabled && (
        <Panel testId="counter-off">
          <EmptyState title={t('ai.counter.off.title')} description={t('ai.counter.off.help')} headingLevel={2} actions={<Button label={t('findings.title')} href="/findings" />} />
        </Panel>
      )}
      {d?.enabled && (
        <>
          <HStack gap={3} wrap="wrap">
            <Selector
              label={t('findings.filters.project')}
              value={projectId}
              width={260}
              options={[{ value: ALL, label: t('triage.rules.allProjects') }, ...(projects.data?.projects ?? []).map(p => ({ value: p.project_id, label: p.project_name }))]}
              onChange={(v) => {
                setPage(1)
                setProjectId(v ?? ALL)
              }}
            />
            <Selector
              label={t('ai.counter.filter')}
              value={conclusion}
              width={300}
              options={[{ value: ALL, label: `${t('ai.counter.every')} (${all})` }, ...COUNTER_CONCLUSIONS.map(c => ({ value: c, label: `${t(`ai.counter.conclusions.${c}`)} (${d.counts[c]})` }))]}
              onChange={(v) => {
                setPage(1)
                setConclusion((v ?? ALL) as CounterConclusion | typeof ALL)
              }}
            />
          </HStack>
          {d.items.length
            ? d.items.map(r => <Review key={r.id} r={r} />)
            : (
                <Panel testId="counter-empty">
                  <EmptyState title={t('ai.counter.empty.title')} description={t('ai.counter.empty.help')} headingLevel={2} actions={<Button label={t('findings.title')} href="/findings" />} />
                </Panel>
              )}
          {d.total > PAGE && (
            <HStack hAlign="end">
              <Pagination page={page} onChange={setPage} totalItems={d.total} pageSize={PAGE} label={t('ai.counter.open')} />
            </HStack>
          )}
        </>
      )}
    </PageFrame>
  )
}

function Review({ r }: { r: CounterReviewRow }) {
  const { t } = useI18n()
  const isWide = useMediaQuery('(min-width: 768px)')
  const place = r.path ? `${r.path}${r.start_line ? `:${r.start_line}` : ''}` : r.rule_id
  const side = (label: string, text: string) => (
    <div style={{ flex: 1, minWidth: 0, overflowWrap: 'anywhere' }}>
      <VStack gap={1}>
        <Text weight="semibold">{label}</Text>
        <Text>{text}</Text>
      </VStack>
    </div>
  )
  const sides = [side(t(`ai.counter.refute.${r.refuted ? 'yes' : 'no'}`), r.refute), side(t(`ai.counter.prove.${r.proven ? 'yes' : 'no'}`), r.prove)] as const
  return (
    <Panel title={r.title} help={`${r.project_name} · ${place}`} actions={<Button label={t('ai.counter.review')} size="sm" href={`/findings?finding=${r.id}`} />} testId={`counter-${r.id}`}>
      <VStack gap={3}>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <SeverityBadge severity={r.severity} />
          <Badge variant={COLORS[r.conclusion]} label={t(`ai.counter.conclusions.${r.conclusion}`)} />
          <Text type="supporting" color="secondary">{t(r.disagreement ? `ai.counter.disagreement.${r.disagreement}` : 'ai.counter.agree')}</Text>
        </HStack>
        {isWide
          ? (
              <HStack gap={6} vAlign="start">
                {sides[0]}
                {sides[1]}
              </HStack>
            )
          : (
              <VStack gap={3}>
                {sides[0]}
                {sides[1]}
              </VStack>
            )}
        <Text type="supporting" color="secondary">{t('ai.explain.mark', { model: r.model ?? '—' })}</Text>
      </VStack>
    </Panel>
  )
}
