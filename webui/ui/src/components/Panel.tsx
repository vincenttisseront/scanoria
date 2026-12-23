// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Carte d'une section de page, comme UCard côté Vue : titre, aide et actions
// dans un en-tête séparé par un trait, puis le corps.

import type { ReactNode } from 'react'
import { Card } from '@astryxdesign/core/Card'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Layout, LayoutContent, LayoutHeader } from '@astryxdesign/core/Layout'
import { StackItem } from '@astryxdesign/core/Stack'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'

export interface PanelProps {
  title?: string
  help?: string
  actions?: ReactNode
  children: ReactNode
  testId?: string
}

export function Panel({ title, help, actions, children, testId }: PanelProps) {
  return (
    <Card padding={0} width="100%" data-testid={testId}>
      <Layout
        height="auto"
        header={(title || help || actions) && (
          <LayoutHeader hasDivider padding={4}>
            <HStack gap={3} paddingInline={2} vAlign="center">
              <StackItem size="fill">
                <VStack gap={1}>
                  {title && <Heading level={2}>{title}</Heading>}
                  {help && <Text as="p" display="block" color="secondary">{help}</Text>}
                </VStack>
              </StackItem>
              {actions && <StackItem style={{ flexShrink: 0 }}>{actions}</StackItem>}
            </HStack>
          </LayoutHeader>
        )}
        content={(
          <LayoutContent padding={6}>
            <VStack gap={4}>{children}</VStack>
          </LayoutContent>
        )}
      />
    </Card>
  )
}
