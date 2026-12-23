// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chiffres clés du tableau de bord : résultats à corriger par gravité, projets
// par dernier verdict, activité des analyses sur 24 heures et avis de veille à
// haut risque de la semaine. Chaque tuile mène à la page qui détaille le
// chiffre. Un chiffre illisible affiche un tiret, jamais zéro.

import type { ComponentType, ReactNode, SVGProps } from 'react'
import { ClickableCard } from '@astryxdesign/core/ClickableCard'
import { Grid } from '@astryxdesign/core/Grid'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Skeleton } from '@astryxdesign/core/Skeleton'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { FolderGit2, ListChecks, Rss, ScanSearch } from 'lucide-react'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { SegmentBar, SEVERITY_COLOR, TONE_COLOR, type Segment } from '../viz'
import { SEVERITIES, type Overview } from './types'

interface TileProps {
  id: string
  icon: ComponentType<SVGProps<SVGSVGElement>>
  title: string
  value: string
  caption: string
  href: string
  figure?: ReactNode
}

function Tile({ id, icon, title, value, caption, href, figure }: TileProps) {
  const { t } = useI18n()
  return (
    <ClickableCard label={t('dashboard.figures.tile', { title, value, caption })} href={href} padding={4} height="100%" data-testid={`figure-${id}`}>
      <VStack gap={2} height="100%">
        <HStack gap={2} vAlign="center">
          <Icon icon={icon} color="secondary" size="sm" />
          <Text type="label" color="secondary">{title}</Text>
        </HStack>
        <Text size="3xl" weight="semibold" hasTabularNumbers data-testid={`figure-${id}-value`}>{value}</Text>
        {figure}
        <Text type="supporting" color="secondary">{caption}</Text>
      </VStack>
    </ClickableCard>
  )
}

/** Liste « 3 critiques, 12 hautes » des parts non nulles, dans l'ordre donné. */
function parts(items: { n: number, text: string }[]): string {
  return items.filter(i => i.n > 0).map(i => i.text).join(', ')
}

export function KeyFigures({ overview, advisories, advisoriesTruncated = false }: {
  overview: Overview | null
  /** null : veille illisible ; undefined : lecture en cours. */
  advisories: number | null | undefined
  /** La veille n'a lu qu'une partie des résultats : le chiffre est un minimum. */
  advisoriesTruncated?: boolean
}) {
  const { t, tn } = useI18n()
  const fmt = useFormat()

  if (!overview) {
    return (
      <Grid columns={{ minWidth: 220, max: 4 }} gap={4} data-testid="figures-loading">
        {[0, 1, 2, 3].map(i => <Skeleton key={i} height={132} index={i} />)}
      </Grid>
    )
  }

  const f = overview.findings
  const severitySegments: Segment[] = SEVERITIES.map(s => ({
    key: s, value: f[s], color: SEVERITY_COLOR[s]!, label: tn(`dashboard.figures.severity.${s}`, f[s]),
  }))
  const findingsCaption = f.open === 0
    ? t('dashboard.figures.findingsNone')
    : parts([
      { n: f.critical, text: tn('dashboard.figures.severity.critical', f.critical) },
      { n: f.high, text: tn('dashboard.figures.severity.high', f.high) },
    ]) || t('dashboard.figures.findingsNoSevere')

  const p = overview.projects
  const verdictSegments: Segment[] = [
    { key: 'failed', value: p.failed, color: TONE_COLOR.error, label: tn('dashboard.figures.verdict.failed', p.failed) },
    { key: 'inconclusive', value: p.inconclusive, color: TONE_COLOR.warning, label: tn('dashboard.figures.verdict.inconclusive', p.inconclusive) },
    { key: 'passed', value: p.passed, color: TONE_COLOR.success, label: tn('dashboard.figures.verdict.passed', p.passed) },
    { key: 'never', value: p.never, color: TONE_COLOR.neutral, label: tn('dashboard.figures.verdict.never', p.never) },
  ]
  const projectsCaption = p.total > 0 && p.passed === p.total
    ? t('dashboard.figures.projectsAllPassed')
    : parts(verdictSegments.map(s => ({ n: s.value, text: s.label })))

  const s = overview.scans
  const scansCaption = parts([
    { n: s.running, text: t('dashboard.figures.scansRunning', { count: s.running }) },
    { n: s.queued, text: t('dashboard.figures.scansQueued', { count: s.queued }) },
    { n: s.error_24h, text: t('dashboard.figures.scansError', { count: s.error_24h }) },
  ]) || t('dashboard.figures.scansIdle')

  let advisoriesValue = '—'
  if (typeof advisories === 'number') {
    advisoriesValue = advisoriesTruncated ? t('dashboard.figures.atLeast', { count: fmt.count(advisories) }) : fmt.count(advisories)
  }
  let advisoriesCaption = t('dashboard.figures.advisoriesHelp')
  if (advisories === null) advisoriesCaption = t('dashboard.figures.advisoriesUnavailable')
  else if (advisories === 0) advisoriesCaption = t('dashboard.figures.advisoriesNone')

  return (
    <Grid columns={{ minWidth: 220, max: 4 }} gap={4} data-testid="figures">
      <Tile
        id="findings"
        icon={ListChecks}
        title={t('dashboard.figures.findings')}
        value={fmt.count(f.open)}
        caption={findingsCaption}
        href="/findings"
        figure={<SegmentBar segments={severitySegments} label={severitySegments.filter(x => x.value > 0).map(x => x.label).join(', ') || findingsCaption} testId="figure-findings-bar" />}
      />
      <Tile
        id="projects"
        icon={FolderGit2}
        title={t('dashboard.figures.projects')}
        value={fmt.count(p.total)}
        caption={projectsCaption}
        href="/projects"
        figure={<SegmentBar segments={verdictSegments} label={projectsCaption} testId="figure-projects-bar" />}
      />
      <Tile
        id="scans"
        icon={ScanSearch}
        title={t('dashboard.figures.scans')}
        value={fmt.count(s.done_24h)}
        caption={scansCaption}
        href="/scans"
      />
      <Tile
        id="advisories"
        icon={Rss}
        title={t('dashboard.figures.advisories')}
        value={advisoriesValue}
        caption={advisoriesCaption}
        href="/veille?days=7&risk=high"
      />
    </Grid>
  )
}
