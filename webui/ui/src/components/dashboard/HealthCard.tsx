// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Santé globale, en tête du tableau de bord : un état (bonne, à surveiller,
// critique), un score sur 100 et les trois raisons principales, chacune avec
// un lien vers la page où agir ; les autres raisons se déplient. Données :
// GET /api/dashboard/health. Indicatif : ne bloque rien, n'entre dans aucun
// verdict.

import { useId, useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Item } from '@astryxdesign/core/Item'
import { Skeleton } from '@astryxdesign/core/Skeleton'
import { Spinner } from '@astryxdesign/core/Spinner'
import { StackItem } from '@astryxdesign/core/Stack'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { ChevronDown, ChevronRight, ChevronUp, CircleAlert, ShieldAlert, ShieldCheck, ShieldX, TriangleAlert } from 'lucide-react'
import { useFormat } from '../../lib/format'
import { useI18n } from '../../lib/i18n'
import type { LiveQuery } from '../../lib/useLiveQuery'
import { ScoreRing, TONE_COLOR, type Tone } from '../viz'
import type { Health, HealthReason } from './types'

const TOP = 3

const LEVELS = {
  good: { tone: 'success', icon: ShieldCheck },
  warning: { tone: 'warning', icon: ShieldAlert },
  critical: { tone: 'error', icon: ShieldX },
} as const satisfies Record<Health['level'], { tone: Tone, icon: typeof ShieldCheck }>

function Reason({ reason, text }: { reason: HealthReason, text: string }) {
  const critical = reason.level === 'critical'
  return (
    <Item
      as="li"
      density="compact"
      href={reason.to}
      label={text}
      labelLines={3}
      startContent={<Icon icon={critical ? CircleAlert : TriangleAlert} color={critical ? 'error' : 'warning'} size="sm" />}
      endContent={<Icon icon={ChevronRight} color="secondary" size="sm" />}
      data-testid={`health-reason-${reason.code}`}
    />
  )
}

export function HealthCard({ query }: { query: LiveQuery<Health> }) {
  const { t, tn } = useI18n()
  const fmt = useFormat()
  const [expanded, setExpanded] = useState(false)
  const restId = useId()
  const { data: health, failed, loading } = query

  if (!health) {
    if (failed) return <Banner status="info" collapsible={false} title={t('dashboard.health.unavailable')} data-testid="health-failed" />
    return <Skeleton height={112} data-testid="health-loading" />
  }

  const level = LEVELS[health.level]
  const top = health.reasons.slice(0, TOP)
  const rest = health.reasons.slice(TOP)
  // Accord en nombre sur le compte de la raison (ou sur le nombre de jours du certificat).
  const text = (r: HealthReason) => {
    const n = typeof r.params.count === 'number' ? r.params.count : r.params.days
    return typeof n === 'number' ? tn(`dashboard.health.reasons.${r.code}`, n, r.params) : t(`dashboard.health.reasons.${r.code}`, r.params)
  }

  return (
    <Card
      padding={5}
      width="100%"
      data-testid="health-card"
      data-level={health.level}
      aria-busy={loading}
      style={{ borderInlineStart: `4px solid ${TONE_COLOR[level.tone]}` }}
    >
      <VStack gap={3}>
        <HStack gap={6} vAlign="center" wrap="wrap">
          <HStack gap={4} vAlign="center">
            <ScoreRing score={health.score} tone={level.tone} label={t('dashboard.health.scoreAria', { score: health.score })} />
            <VStack gap={1}>
              <HStack gap={1.5} vAlign="center">
                <Icon icon={level.icon} color={level.tone} size="sm" />
                <Text type="supporting" color="secondary">{t('dashboard.health.title')}</Text>
                {loading && <Spinner size="sm" aria-label={t('dashboard.health.refreshing')} />}
              </HStack>
              <Heading level={2} type="display-3" data-testid="health-level">{t(`dashboard.health.level.${health.level}`)}</Heading>
              <Text type="supporting" color="secondary">
                {health.reasons.length
                  ? tn('dashboard.health.count', health.reasons.length, { checks: health.checks.length })
                  : t('dashboard.health.allGood', { checks: health.checks.length })}
              </Text>
              {failed && !loading && (
                <HStack gap={1} vAlign="center" data-testid="health-stale">
                  <Icon icon={TriangleAlert} color="warning" size="xsm" />
                  <Text type="supporting" color="secondary">{t('dashboard.health.stale', { date: fmt.date(health.generated_at) })}</Text>
                </HStack>
              )}
            </VStack>
          </HStack>
          <StackItem size="fill" style={{ minWidth: 'min(100%, 20rem)' }}>
            {top.length
              ? (
                  <VStack as="ul" gap={0} data-testid="health-reasons">
                    {top.map(r => <Reason key={r.code} reason={r} text={text(r)} />)}
                  </VStack>
                )
              : <Text as="p" display="block" color="secondary">{t('dashboard.health.goodHelp')}</Text>}
          </StackItem>
        </HStack>
        {rest.length > 0 && (
          <VStack gap={1} hAlign="start">
            <Button
              label={expanded ? t('dashboard.health.less') : tn('dashboard.health.more', rest.length)}
              variant="ghost"
              size="sm"
              endContent={<Icon icon={expanded ? ChevronUp : ChevronDown} size="sm" />}
              aria-expanded={expanded}
              aria-controls={restId}
              data-testid="health-more"
              onClick={() => setExpanded(v => !v)}
            />
            {expanded && (
              <VStack as="ul" gap={0} id={restId} width="100%">
                {rest.map(r => <Reason key={r.code} reason={r} text={text(r)} />)}
              </VStack>
            )}
          </VStack>
        )}
      </VStack>
    </Card>
  )
}
