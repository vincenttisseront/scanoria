// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Projets les plus exposés d'abord : dernier verdict du quality gate, nombre
// de résultats à corriger et leur gravité, tendance sur 30 jours (résultats
// ouverts, dont critiques et élevés, sur la même échelle) et écart sur la
// période. Un clic ouvre les résultats du projet. La tendance arrive par une
// lecture séparée (GET /api/findings/trend) : la liste s'affiche sans elle.

import { useEffect, useState } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Item } from '@astryxdesign/core/Item'
import { Spinner } from '@astryxdesign/core/Spinner'
import { StatusDot } from '@astryxdesign/core/StatusDot'
import { Text } from '@astryxdesign/core/Text'
import { Tooltip } from '@astryxdesign/core/Tooltip'
import { VStack } from '@astryxdesign/core/VStack'
import { Minus, TrendingDown, TrendingUp } from 'lucide-react'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'
import { LegendMark, Sparkline, type Tone } from '../viz'
import type { Overview, OverviewProject, Trend, TrendResponse } from './types'

const VERDICT_TONE: Record<string, Tone> = { passed: 'success', failed: 'error', inconclusive: 'warning' }

function Delta({ delta }: { delta: number }) {
  const { t } = useI18n()
  const icon = delta > 0 ? TrendingUp : delta < 0 ? TrendingDown : Minus
  const color = delta > 0 ? 'error' : delta < 0 ? 'success' : 'secondary'
  return (
    <Tooltip content={t('dashboard.trends.deltaHelp')}>
      <HStack gap={0.5} vAlign="center" data-testid="trend-delta">
        <Icon icon={icon} color={color} size="xsm" />
        <Text type="supporting" color="secondary" hasTabularNumbers>{delta > 0 ? `+${delta}` : String(delta)}</Text>
      </HStack>
    </Tooltip>
  )
}

function ProjectRow({ project, trend, days, showTrend, onPoint }: {
  project: OverviewProject
  trend: Trend | undefined
  days: string[]
  showTrend: boolean
  /** Jour survolé sur la courbe, en clair ; null quand le survol cesse. */
  onPoint: (text: string | null) => void
}) {
  const { t, tn, locale } = useI18n()
  const fmt = useFormat()

  const verdict = project.verdict
    ? t(`scans.verdicts.${project.verdict}`)
    : t('dashboard.projects.neverScanned')
  const severe = [
    project.critical ? tn('dashboard.figures.severity.critical', project.critical) : '',
    project.high ? tn('dashboard.figures.severity.high', project.high) : '',
  ].filter(Boolean).join(', ')

  const dayLabel = (d: string | undefined) => (d
    ? new Date(`${d}T12:00:00Z`).toLocaleDateString(locale === 'en' ? 'en-GB' : 'fr-FR', { day: 'numeric', month: 'short', timeZone: 'UTC' })
    : '')
  const pointTitle = (i: number) => t('dashboard.trends.point', { name: project.name, date: dayLabel(days[i]), open: trend?.open[i] ?? 0, severe: trend?.severe[i] ?? 0 })
  const delta = trend ? (trend.open.at(-1) ?? 0) - (trend.open[0] ?? 0) : null

  return (
    <Item
      as="li"
      href={`/findings?project_id=${encodeURIComponent(project.id)}`}
      label={project.name}
      labelLines={1}
      description={(
        <HStack gap={2} vAlign="center" wrap="wrap">
          <HStack gap={1.5} vAlign="center">
            <StatusDot variant={project.verdict ? VERDICT_TONE[project.verdict]! : 'neutral'} label={verdict} />
            <Text type="supporting" color="secondary">{verdict}</Text>
          </HStack>
          {severe && <Text type="supporting" color="secondary">{severe}</Text>}
        </HStack>
      )}
      endContent={(
        <HStack gap={4} vAlign="center">
          {showTrend && trend && trend.open.some(n => n > 0) && (
            <Sparkline
              open={trend.open}
              severe={trend.severe}
              label={t('dashboard.trends.aria', { name: project.name, open: trend.open.at(-1) ?? 0, severe: trend.severe.at(-1) ?? 0 })}
              pointTitle={pointTitle}
              onHover={i => onPoint(i === null ? null : pointTitle(i))}
            />
          )}
          <VStack gap={0} hAlign="end" style={{ minWidth: '3.5rem' }}>
            <Text weight="semibold" hasTabularNumbers data-testid="project-open">{fmt.count(project.open)}</Text>
            {delta !== null && <Delta delta={delta} />}
          </VStack>
        </HStack>
      )}
      data-testid={`project-${project.id}`}
    />
  )
}

export function ProjectsPanel({ overview, trend, trendLoading, trendFailed = false, showTrend }: {
  overview: Overview
  trend: TrendResponse | null
  trendLoading: boolean
  trendFailed?: boolean
  showTrend: boolean
}) {
  const { t, tn } = useI18n()
  // Valeurs du jour survolé, lues à côté de la légende : la ligne ne bouge pas sous le pointeur.
  const [point, setPoint] = useState<string | null>(null)
  // Une tendance relue peut retirer la courbe survolée : son texte ne doit pas rester.
  useEffect(() => setPoint(null), [trend])
  const byProject = new Map((trend?.projects ?? []).map(p => [p.project_id, p]))
  const hidden = overview.projects.total - overview.top_projects.length
  return (
    <Panel
      title={t('dashboard.projects.title')}
      testId="dashboard-projects"
      actions={<Button label={t('dashboard.projects.all')} href="/projects" variant="ghost" size="sm" />}
    >
      {showTrend && (
        <HStack gap={4} vAlign="center" wrap="wrap">
          <HStack gap={1.5} vAlign="center">
            <LegendMark color="var(--color-accent)" />
            <Text type="supporting" color="secondary">{t('dashboard.trends.open')}</Text>
          </HStack>
          <HStack gap={1.5} vAlign="center">
            <LegendMark color="var(--color-error)" />
            <Text type="supporting" color="secondary">{t('dashboard.trends.severe')}</Text>
          </HStack>
          {trendLoading && !trend && <Spinner size="sm" aria-label={t('app.loading')} />}
          {point && <Text type="supporting" weight="medium" data-testid="trend-point">{point}</Text>}
        </HStack>
      )}
      {trendFailed && !trend && (
        <Text type="supporting" color="secondary" data-testid="trend-unavailable">{t('dashboard.trends.unavailable')}</Text>
      )}
      <VStack as="ul" gap={0}>
        {overview.top_projects.map(p => (
          <ProjectRow key={p.id} project={p} trend={byProject.get(p.id)} days={trend?.days ?? []} showTrend={showTrend} onPoint={setPoint} />
        ))}
      </VStack>
      {hidden > 0 && <Text type="supporting" color="secondary">{tn('dashboard.trends.more', hidden)}</Text>}
    </Panel>
  )
}
