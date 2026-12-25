// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Applications en ligne : état d'accès et résultats ouverts, communs à la
// liste et à la page d'une application. Un état non atteint n'est jamais vert
// et des résultats inconnus ne sont jamais écrits « 0 ».

import { Badge } from '@astryxdesign/core/Badge'
import { HStack } from '@astryxdesign/core/HStack'
import { Text } from '@astryxdesign/core/Text'
import type { AccessState, OnlineApplication, SeverityCounts } from '#shared/online'
import { useI18n } from '../../lib/i18n'
import { SEVERITIES } from '../dashboard/types'

export type ShownState = AccessState | 'unknown' | 'never'

export const STATE_VARIANT = {
  'reached': 'success', 'filtered': 'warning', 'auth-required': 'info', 'blocked': 'error',
  'degraded': 'warning', 'unreachable': 'error', 'login-failed': 'error', 'unknown': 'neutral', 'never': 'neutral',
} as const satisfies Record<ShownState, string>

export function shownState(app: Pick<OnlineApplication, 'last_scan'>): ShownState {
  if (!app.last_scan) return 'never'
  return app.last_scan.access ?? 'unknown'
}

export function AccessBadge({ state }: { state: ShownState }) {
  const { t } = useI18n()
  return <Badge variant={STATE_VARIANT[state]} label={t(`online.states.${state}`)} data-state={state} />
}

const BADGE = { critical: 'error', high: 'orange', medium: 'warning', low: 'info', info: 'neutral' } as const

/** « 2 hautes, 5 moyennes » : seulement les gravités présentes. */
export function OpenFindings({ counts, partial = false }: { counts: SeverityCounts | null, partial?: boolean }) {
  const { t, tn } = useI18n()
  if (!counts) return <Text type="supporting" color="secondary">{t('online.findingsUnknown')}</Text>
  const present = SEVERITIES.filter(s => counts[s] > 0)
  if (!present.length) return <Text type="supporting" color="secondary">{t(partial ? 'online.findingsNonePartial' : 'online.findingsNone')}</Text>
  return (
    <HStack gap={1} wrap="wrap">
      {present.map(s => <Badge key={s} variant={BADGE[s]} label={tn(`dashboard.figures.severity.${s}`, counts[s])} />)}
    </HStack>
  )
}
