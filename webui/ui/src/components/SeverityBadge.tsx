// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Gravité normalisée d'un résultat (critical … info), traduite et colorée.

import { Badge } from '@astryxdesign/core/Badge'
import { useI18n } from '../lib/i18n'

const VARIANTS = { critical: 'error', high: 'orange', medium: 'warning', low: 'info', info: 'neutral' } as const

export function SeverityBadge({ severity }: { severity: string }) {
  const { t, te } = useI18n()
  const key = `findings.severity.${severity}`
  return <Badge variant={VARIANTS[severity as keyof typeof VARIANTS] ?? 'neutral'} label={te(key) ? t(key) : severity} />
}
