// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Tableau de bord (1.4.18) : ce qui demande une action d'abord.
// 1. Santé globale : état, score, raisons principales avec lien.
// 2. Alertes, seulement s'il y en a (état de l'appliance, re-corrélations,
//    vigilance, sauvegardes, diagnostics IA pour les administrateurs).
// 3. Chiffres clés : résultats à corriger, projets par verdict, analyses sur
//    24 heures, avis de veille à haut risque.
// 4. Projets les plus exposés avec leur tendance, et dernières analyses.
// 5. Appliance : identité, services et disques, tests de fumée.
// Sans projet, les blocs 3 et 4 laissent la place aux premiers pas.
// Santé et chiffres sont relus chaque minute et au retour sur l'onglet.

import { useRef, useState } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Grid, GridSpan } from '@astryxdesign/core/Grid'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Skeleton } from '@astryxdesign/core/Skeleton'
import { VStack } from '@astryxdesign/core/VStack'
import { FolderPlus, RefreshCw } from 'lucide-react'
import { ApplianceDiagnosis, useApplianceDiagnosis } from '../components/ApplianceDiagnosis'
import { DashboardAlerts, type AlertsHandle } from '../components/dashboard/Alerts'
import { ApplianceSection } from '../components/dashboard/ApplianceSection'
import { HealthCard } from '../components/dashboard/HealthCard'
import { KeyFigures } from '../components/dashboard/KeyFigures'
import { ProjectsPanel } from '../components/dashboard/ProjectsPanel'
import { RecentScans } from '../components/dashboard/RecentScans'
import type { Health, Overview, TrendResponse } from '../components/dashboard/types'
import { ErrorAlert } from '../components/ErrorAlert'
import { Panel } from '../components/Panel'
import { StateAlert } from '../components/StateAlert'
import { useApplianceState } from '../lib/appliance-state'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useLiveQuery } from '../lib/useLiveQuery'
import { PageFrame } from '../shell/PageFrame'

export default function DashboardPage() {
  const { t } = useI18n()
  const session = useSession()
  const health = useLiveQuery<Health>('/api/dashboard/health')
  const overview = useLiveQuery<Overview>('/api/dashboard/overview')
  const trend = useLiveQuery<TrendResponse>('/api/findings/trend?days=30', 0)
  const veille = useLiveQuery<{ total: number, truncated?: boolean }>('/api/veille?days=7&risk=high&limit=1', 0)
  const appliance = useApplianceState()
  const diagnosis = useApplianceDiagnosis()
  const alerts = useRef<AlertsHandle>(null)
  const isWide = useMediaQuery('(min-width: 1280px)')
  const hasRoomForTrend = useMediaQuery('(min-width: 640px)')

  // Indicateur du bouton Actualiser : l'action demandée seulement, pas la relecture de chaque minute.
  const [refreshing, setRefreshing] = useState(false)
  async function refreshAll() {
    setRefreshing(true)
    try {
      await Promise.all([
        health.reload(), overview.reload(), trend.reload(), veille.reload(),
        appliance.refresh(), diagnosis.refresh(), alerts.current?.reload(),
      ])
    }
    finally {
      setRefreshing(false)
    }
  }
  async function afterSelftest() {
    await Promise.all([appliance.refresh(), health.reload(), diagnosis.refresh()])
  }

  const data = overview.data
  // Un chiffre de veille illisible est « indisponible » (null), jamais zéro ; undefined = en cours de lecture.
  const advisories = veille.data ? veille.data.total : veille.failed ? null : undefined
  const isEmpty = data !== null && data.projects.total === 0

  return (
    <PageFrame
      title={t('dashboard.title')}
      actions={(
        <IconButton
          label={t('common.refresh')}
          variant="ghost"
          icon={<Icon icon={RefreshCw} />}
          isLoading={refreshing}
          onClick={() => void refreshAll()}
          data-testid="dashboard-refresh"
        />
      )}
    >
      <HealthCard query={health} />
      <StateAlert data={appliance.data} failed={appliance.failed} />
      <DashboardAlerts ref={alerts} />
      {diagnosis.alerts.length > 0 && (
        <VStack gap={2} data-testid="dashboard-diagnoses">
          {diagnosis.alerts.map(s => <ApplianceDiagnosis key={s} subjectId={s} />)}
        </VStack>
      )}

      {!data && overview.failed && <ErrorAlert code="network" title={t('dashboard.overviewFailed')} />}
      {isEmpty
        ? (
            <Panel testId="dashboard-empty">
              <EmptyState
                icon={<Icon icon={FolderPlus} size="lg" color="secondary" />}
                title={t('dashboard.empty.title')}
                description={session.can('operator') ? t('dashboard.empty.help') : t('dashboard.empty.helpViewer')}
                headingLevel={2}
                actions={session.can('operator')
                  ? (
                      <>
                        <Button label={t('dashboard.empty.addProject')} href="/projects/new" variant="primary" />
                        <Button label={t('dashboard.empty.openCatalog')} href="/catalog" />
                      </>
                    )
                  : undefined}
              />
            </Panel>
          )
        : !(overview.failed && !data) && (
            <>
              <KeyFigures overview={data} advisories={advisories} advisoriesTruncated={veille.data?.truncated === true} />
              {data
                ? (
                    <Grid columns={isWide ? 3 : 1} gap={6} align="start">
                      <GridSpan columns={isWide ? 2 : 1}>
                        <ProjectsPanel overview={data} trend={trend.data} trendLoading={trend.loading} trendFailed={trend.failed} showTrend={hasRoomForTrend} />
                      </GridSpan>
                      <RecentScans overview={data} />
                    </Grid>
                  )
                : <Skeleton height={280} data-testid="lists-loading" />}
            </>
          )}

      {appliance.state && (
        <ApplianceSection
          state={appliance.state}
          hasSelftestDiagnosis={diagnosis.has('selftest:last')}
          onSelftestDone={afterSelftest}
        />
      )}
    </PageFrame>
  )
}
