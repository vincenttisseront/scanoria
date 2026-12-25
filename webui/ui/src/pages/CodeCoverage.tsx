// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Couverture du code (1.6.6, Q2) : pour chaque langage d'un projet, les outils qui
// ont des règles, combien par type de faille, et les défauts témoins retrouvés.

import { useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { Token } from '@astryxdesign/core/Token'
import { VStack } from '@astryxdesign/core/VStack'
import { RefreshCw } from 'lucide-react'
import { useLocation } from 'react-router'
import { FLAWS, type FlawFamily, type LanguageCoverage } from '#shared/code-coverage'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'

export type ProjectCoverage = {
  project_id: string
  project_name: string
  scan: { id: string, number: number, finished_at: string } | null
  languages: LanguageCoverage[]
  unread_rules: number
  witness_failed: boolean
}

const ALL = 'all'
const NAMES: Record<string, string> = {
  javascript: 'JavaScript', typescript: 'TypeScript', python: 'Python', java: 'Java', go: 'Go', php: 'PHP', kotlin: 'Kotlin', scala: 'Scala', ruby: 'Ruby', csharp: 'C#',
  fsharp: 'F#', vbnet: 'VB.NET', rust: 'Rust', c: 'C', cpp: 'C++', swift: 'Swift', shell: 'Shell', powershell: 'PowerShell', sql: 'SQL', hcl: 'Terraform (HCL)',
}
const languageName = (l: string) => NAMES[l] ?? l
const isMissed = (l: LanguageCoverage) => l.witness !== null && l.witness.found < l.witness.total

export default function CodeCoveragePage() {
  const { t, tn } = useI18n()
  const { api, errorMessage } = useSession()
  const fmt = useFormat()
  const { search } = useLocation()
  const [projectId, setProjectId] = useState(() => new URLSearchParams(search).get('project_id') ?? ALL)
  const list = useQuery('code-coverage', signal => api<{ projects: ProjectCoverage[] }>('/api/code-coverage', { signal }))
  const projects = list.data?.projects ?? []
  const project = projects.find(p => p.project_id === projectId)

  return (
    <PageFrame
      title={t('codeCoverage.title')}
      actions={<IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={list.status === 'pending' && !!list.data} onClick={() => void list.reload()} />}
    >
      <Text as="p" display="block" color="secondary">{t('codeCoverage.help')}</Text>
      <Selector
        label={t('findings.filters.project')}
        value={project ? projectId : ALL}
        width={280}
        options={[{ value: ALL, label: t('triage.rules.allProjects') }, ...projects.map(p => ({ value: p.project_id, label: p.project_name }))]}
        onChange={v => setProjectId(v ?? ALL)}
      />
      {list.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(list.error)} />}
      {!list.data && list.status === 'pending' && <Spinner label={t('app.loading')} />}

      {list.data && !project && (
        <Panel title={t('codeCoverage.projects')} testId="coverage-projects">
          {!projects.length && <EmptyState title={t('codeCoverage.noProject')} isCompact />}
          <VStack gap={2}>
            {projects.map(p => (
              <Item
                key={p.project_id}
                label={p.project_name}
                description={<Text type="supporting" color="secondary">{summary(p)}</Text>}
                endContent={(
                  <HStack gap={2} vAlign="center">
                    <StateBadge project={p} />
                    <Button label={t('codeCoverage.open')} variant="secondary" size="sm" onClick={() => setProjectId(p.project_id)} data-testid={`open-${p.project_id}`} />
                  </HStack>
                )}
              />
            ))}
          </VStack>
        </Panel>
      )}

      {project && !project.scan && <EmptyState title={t('codeCoverage.noScan.title')} description={t('codeCoverage.noScan.help')} />}
      {project?.scan && (
        <>
          <Text as="p" display="block" type="supporting" color="secondary">{t('codeCoverage.from', { number: project.scan.number, ago: fmt.ago(project.scan.finished_at) })}</Text>
          {project.witness_failed && <Banner status="warning" collapsible={false} title={t('codeCoverage.witness.failed')} description={t('codeCoverage.witness.failedHelp')} />}
          {project.unread_rules > 0 && <Banner status="info" collapsible={false} title={tn('codeCoverage.unread', project.unread_rules)} description={t('codeCoverage.unreadHelp')} />}
          {!project.languages.length && <EmptyState title={t('codeCoverage.noLanguage')} />}
          {project.languages.map(l => <LanguagePanel key={l.language} coverage={l} />)}
        </>
      )}
    </PageFrame>
  )

  function summary(p: ProjectCoverage): string {
    if (!p.scan) return t('codeCoverage.noScan.title')
    const bare = p.languages.filter(l => !l.covered).map(l => languageName(l.language))
    const covered = t('codeCoverage.summary', { covered: p.languages.length - bare.length, total: p.languages.length })
    return bare.length ? `${covered} · ${t('codeCoverage.without', { languages: bare.join(', ') })}` : covered
  }
}

function StateBadge({ project }: { project: ProjectCoverage }) {
  const { t } = useI18n()
  if (!project.scan || !project.languages.length) return null
  if (project.languages.some(l => !l.covered)) return <Badge variant="warning" label={t('codeCoverage.state.incomplete')} />
  if (project.languages.some(isMissed)) return <Badge variant="warning" label={t('codeCoverage.state.missed')} />
  return <Badge variant="success" label={t('codeCoverage.state.covered')} />
}

function LanguagePanel({ coverage: l }: { coverage: LanguageCoverage }) {
  const { t, tn } = useI18n()
  const { can } = useSession()
  const tools = l.tools.map(x => (x.rules === null ? t('codeCoverage.toolUnknown', { module: x.id }) : tn('codeCoverage.tool', x.rules, { module: x.id }))).join(' · ')
  const known = l.tools.some(x => x.rules !== null)
  return (
    <Panel
      title={languageName(l.language)}
      help={l.files === null ? undefined : tn('codeCoverage.files', l.files)}
      testId={`coverage-${l.language}`}
      actions={(
        <Badge
          variant={!l.covered || isMissed(l) ? 'warning' : 'success'}
          label={t(!l.covered ? l.failed.length ? 'codeCoverage.state.failed' : 'codeCoverage.state.none' : isMissed(l) ? 'codeCoverage.state.missed' : 'codeCoverage.state.covered')}
        />
      )}
    >
      {l.failed.length > 0 && <Banner status="warning" collapsible={false} title={t('codeCoverage.failed', { modules: l.failed.join(', ') })} description={t('codeCoverage.failedHelp')} />}
      {!l.covered && (
        <VStack gap={2}>
          <Text as="p" display="block">{t(l.failed.length ? 'codeCoverage.nothingRan' : 'codeCoverage.noneHelp', { language: languageName(l.language) })}</Text>
          {(l.suggested.length > 0 || !l.failed.length) && (
            <Text as="p" display="block" color="secondary">
              {l.suggested.length ? t('codeCoverage.suggested', { modules: l.suggested.join(', ') }) : t('codeCoverage.noModule')}
            </Text>
          )}
          {l.suggested.length > 0 && can('admin') && <HStack><Button label={t('codeCoverage.catalog')} variant="secondary" size="sm" href="/catalog" /></HStack>}
        </VStack>
      )}
      {l.covered && (
        <VStack gap={3}>
          <Text as="p" display="block" color="secondary">{tools || t('codeCoverage.running')}</Text>
          {known && <HStack gap={2} wrap="wrap">{FLAWS.map(f => <FlawToken key={f} flaw={f} coverage={l} />)}</HStack>}
          {!known && <Text as="p" display="block" color="secondary">{t('codeCoverage.unknownHelp')}</Text>}
          {l.witness && (
            <Text as="p" display="block" type="supporting" color="secondary">
              {t('codeCoverage.witness.result', { found: l.witness.found, total: l.witness.total, dir: l.witness.dir })}
              {l.witness.found === 0 ? ` ${t('codeCoverage.witness.ignored')}` : isMissed(l) ? ` ${t('codeCoverage.witness.partial')}` : ''}
            </Text>
          )}
          {known && !l.witness && <Text as="p" display="block" type="supporting" color="secondary">{t('codeCoverage.witness.none')}</Text>}
        </VStack>
      )}
    </Panel>
  )
}

function FlawToken({ flaw, coverage }: { flaw: FlawFamily, coverage: LanguageCoverage }) {
  const { t, tn } = useI18n()
  const { rules, witness } = coverage.flaws[flaw]
  const name = t(`codeCoverage.flaws.${flaw}`)
  const count = rules === null ? t('codeCoverage.rulesUnknown') : rules ? tn('codeCoverage.rules', rules) : t('codeCoverage.noRule')
  const missed = witness === 'missed' || witness === 'partial'
  const state = witness === 'found' ? ` ${t('codeCoverage.witness.found')}` : missed ? ` · ${t('codeCoverage.witness.missed')}` : ''
  return <Token label={`${name} : ${count}${state}`} color={missed ? 'orange' : witness === 'found' ? 'green' : rules ? 'blue' : 'gray'} data-testid={`flaw-${coverage.language}-${flaw}`} />
}
