// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Preuves croisées (1.6.14, Q10) : défauts lus dans le code et constatés aussi
// sur l'application en ligne, sur la même route. La page dit aussi, projet par
// projet, ce qui empêche de prouver : ne pas être prouvé n'innocente personne.

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Pagination } from '@astryxdesign/core/Pagination'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { RefreshCw } from 'lucide-react'
import { useLocation } from 'react-router'
import type { Proof, ProofBlocker, ProofLevel, ProofOverview, ProofProject } from '#shared/proofs'
import { Panel } from '../components/Panel'
import { SeverityBadge } from '../components/SeverityBadge'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'

const ALL = 'all'
const PAGE = 20
const NEXT: Record<ProofBlocker, (p: ProofProject) => string> = {
  'no-application': p => `/projects/${p.project_id}`,
  'never-reached': () => '/applications',
  'passive-only': () => '/applications',
  'no-routes': p => `/projects/${p.project_id}`,
}
const place = (s: { path: string | null, start_line: number | null }) => (s.path ? `${s.path}${s.start_line ? `:${s.start_line}` : ''}` : null)

export default function ProofsPage() {
  const { t } = useI18n()
  const { api, errorMessage } = useSession()
  const [projectId, setProjectId] = useState(new URLSearchParams(useLocation().search).get('project_id') ?? ALL)
  const [page, setPage] = useState(1)
  const projects = useQuery('projects', signal => api<{ projects: { project_id: string, project_name: string }[] }>('/api/findings/summary', { signal }))
  const view = useQuery(projectId, signal => api<ProofOverview>('/api/proofs', { query: { project_id: projectId === ALL ? undefined : projectId }, signal }))
  const items = view.data?.items ?? []

  return (
    <PageFrame
      title={t('proofs.title')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={view.status === 'pending' && !!view.data} onClick={() => void view.reload()} />}
    >
      <Text as="p" display="block" color="secondary">{t('proofs.help')}</Text>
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
      {view.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(view.error)} />}
      {!view.data && view.status === 'pending' && <Spinner label={t('app.loading')} />}
      {view.data && !items.length && (
        <Panel testId="proofs-empty">
          <EmptyState title={t('proofs.empty.title')} description={t('proofs.empty.help')} headingLevel={2} />
        </Panel>
      )}
      {items.length > 0 && (
        <Panel title={t('proofs.list')} help={t('proofs.listHelp')}>
          <VStack gap={4} data-testid="proofs-list">
            {items.slice((page - 1) * PAGE, page * PAGE).map(i => <Defect key={i.code.id} item={i} />)}
          </VStack>
          {view.data?.truncated && <Text type="supporting" color="secondary">{t('proofs.truncated')}</Text>}
          {items.length > PAGE && (
            <HStack hAlign="end">
              <Pagination page={page} onChange={setPage} totalItems={items.length} pageSize={PAGE} label={t('proofs.list')} />
            </HStack>
          )}
        </Panel>
      )}
      {!!view.data?.projects.length && (
        <Panel title={t('proofs.projects')} help={t('proofs.projectsHelp')} testId="proofs-projects">
          <VStack gap={3}>{view.data.projects.map(p => <Project key={p.project_id} project={p} />)}</VStack>
        </Panel>
      )}
    </PageFrame>
  )
}

function LevelBadge({ level }: { level: ProofLevel }) {
  const { t } = useI18n()
  return <Badge variant={level === 'proven' ? 'error' : 'neutral'} label={t(`findings.proof.level.${level}`)} />
}

function Defect({ item }: { item: ProofOverview['items'][number] }) {
  const { t } = useI18n()
  const isWide = useMediaQuery('(min-width: 768px)')
  const badges = (
    <HStack gap={1} wrap="wrap">
      <LevelBadge level={item.level} />
      <SeverityBadge severity={item.code.severity} />
    </HStack>
  )
  return (
    <div data-testid={`proof-${item.code.id}`}>
      <Item
        label={item.code.title}
        description={[item.project_name, place(item.code), item.code.tool].filter(Boolean).join(' · ')}
        href={`/findings?finding=${item.code.id}`}
        endContent={isWide ? badges : undefined}
      />
      {!isWide && <div style={{ paddingInline: 8 }}>{badges}</div>}
      <div style={{ paddingInlineStart: isWide ? 24 : 8 }}>
        <Text type="supporting" color="secondary">{t('proofs.seen')}</Text>
        {item.proofs.map(p => <Evidence key={p.online.id} proof={p} />)}
      </div>
    </div>
  )
}

function Evidence({ proof }: { proof: Proof }) {
  const { t } = useI18n()
  const fmt = useFormat()
  const e = proof.online.endpoint
  const address = e ? `${e.method ?? ''} ${e.path}`.trim() : null
  // Pour une CVE, le constat dit plus que l'adresse.
  const where = proof.basis === 'cve' ? '' : [address, e?.param ? t('findings.proof.param', { name: e.param }) : null].filter(Boolean).join(' · ')
  return (
    <Item
      label={where || proof.online.title}
      description={[where ? proof.online.title : address, proof.online.application?.name, proof.online.tool, fmt.ago(proof.online.seen_at), t(`findings.proof.basis.${proof.basis}`)].filter(Boolean).join(' · ')}
      href={`/findings?finding=${proof.online.id}`}
    />
  )
}

function Project({ project: p }: { project: ProofProject }) {
  const { t, tn } = useI18n()
  const counts = [tn('proofs.candidates', p.candidates), p.proven ? tn('proofs.proven', p.proven) : null, p.probable ? tn('proofs.probable', p.probable) : null].filter(Boolean).join(' · ')
  return (
    <HStack gap={3} vAlign="center" wrap="wrap" data-testid={`proofs-project-${p.project_id}`}>
      <div style={{ flex: '1 1 260px', minWidth: 0 }}>
        <VStack gap={1}>
          <Text weight="semibold">{p.project_name}</Text>
          <Text type="supporting" color="secondary">{counts}</Text>
          <Text>{t(`proofs.blocker.${p.blocker ?? 'none'}`)}</Text>
        </VStack>
      </div>
      {p.blocker && <Button label={t(`proofs.next.${p.blocker}`)} size="sm" variant="secondary" href={NEXT[p.blocker](p)} />}
    </HStack>
  )
}
