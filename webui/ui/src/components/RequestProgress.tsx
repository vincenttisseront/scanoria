// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Indicateur d'attente d'une demande au service root (étape courante traduite).

import { HStack } from '@astryxdesign/core/HStack'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'

export function RequestProgress({ active, label }: { active: boolean, label: string }) {
  if (!active) return null
  return (
    <HStack gap={2} vAlign="center" role="status" aria-live="polite" data-testid="request-progress">
      <Spinner size="sm" label={label} />
      <Text color="secondary" type="supporting">{label}</Text>
    </HStack>
  )
}
