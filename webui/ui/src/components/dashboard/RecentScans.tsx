// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Dernières analyses, toutes confondues : projet et numéro, référence, état ou
// verdict, ancienneté. Une analyse en cours tourne ; un clic ouvre sa page.

import type { ComponentType, SVGProps } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { Icon } from '@astryxdesign/core/Icon'
import { Item } from '@astryxdesign/core/Item'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { Tooltip } from '@astryxdesign/core/Tooltip'
import { VStack } from '@astryxdesign/core/VStack'
import { Ban, CircleCheck, CircleHelp, CircleX, Clock, TriangleAlert } from 'lucide-react'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import { Panel } from '../Panel'
import type { Overview, OverviewScan } from './types'

type IconColor = 'success' | 'error' | 'warning' | 'secondary'
type Glyph = ComponentType<SVGProps<SVGSVGElement>>

const RUNNING = new Set(['dispatched', 'running', 'ingesting'])

/** Icône et texte d'une analyse : son verdict une fois terminée, sinon son état. */
export function scanState(scan: Pick<OverviewScan, 'status' | 'verdict'>): { key: string, icon: Glyph | null, color: IconColor } {
  if (scan.status === 'done' && scan.verdict === 'passed') return { key: 'scans.verdicts.passed', icon: CircleCheck, color: 'success' }
  if (scan.status === 'done' && scan.verdict === 'failed') return { key: 'scans.verdicts.failed', icon: CircleX, color: 'error' }
  if (scan.status === 'done' && scan.verdict === 'inconclusive') return { key: 'scans.verdicts.inconclusive', icon: CircleHelp, color: 'warning' }
  if (RUNNING.has(scan.status)) return { key: `scans.statuses.${scan.status}`, icon: null, color: 'secondary' }
  if (scan.status === 'error') return { key: 'scans.statuses.error', icon: TriangleAlert, color: 'error' }
  if (scan.status === 'cancelled') return { key: 'scans.statuses.cancelled', icon: Ban, color: 'secondary' }
  if (scan.status === 'queued') return { key: 'scans.statuses.queued', icon: Clock, color: 'secondary' }
  return { key: `scans.statuses.${scan.status}`, icon: CircleHelp, color: 'secondary' }
}

function ScanRow({ scan }: { scan: OverviewScan }) {
  const { t, te } = useI18n()
  const fmt = useFormat()
  const state = scanState(scan)
  const label = te(state.key) ? t(state.key) : scan.status
  const at = scan.finished_at ?? scan.started_at ?? scan.queued_at
  return (
    <Item
      as="li"
      href={`/scans/${encodeURIComponent(scan.id)}`}
      label={t('dashboard.scans.name', { project: scan.project_name, number: scan.number })}
      labelLines={1}
      description={t('dashboard.scans.detail', { state: label, ref: scan.ref })}
      descriptionLines={1}
      startContent={state.icon
        ? <Icon icon={state.icon} color={state.color} size="sm" label={label} />
        : <Spinner size="sm" aria-label={label} />}
      endContent={(
        <Tooltip content={fmt.date(at)}>
          <Text type="supporting" color="secondary">{fmt.ago(at)}</Text>
        </Tooltip>
      )}
      data-testid={`scan-${scan.id}`}
      data-state={scan.status === 'done' ? scan.verdict ?? 'done' : scan.status}
    />
  )
}

export function RecentScans({ overview }: { overview: Overview }) {
  const { t } = useI18n()
  return (
    <Panel
      title={t('dashboard.scans.title')}
      testId="dashboard-scans"
      actions={<Button label={t('dashboard.scans.all')} href="/scans" variant="ghost" size="sm" />}
    >
      {overview.recent_scans.length
        ? (
            <VStack as="ul" gap={0}>
              {overview.recent_scans.map(s => <ScanRow key={s.id} scan={s} />)}
            </VStack>
          )
        : <Text as="p" display="block" color="secondary">{t('dashboard.scans.empty')}</Text>}
    </Panel>
  )
}
