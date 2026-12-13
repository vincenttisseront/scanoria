// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Message d'erreur actionnable : le message, puis, quand le code est connu, la
// cause probable, ce qu'il faut faire, une commande de diagnostic à copier
// (à lancer sur l'appliance) et les liens vers l'aide et la page qui corrige.

import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Code } from '@astryxdesign/core/Code'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Text } from '@astryxdesign/core/Text'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { Copy } from 'lucide-react'
import { useErrorHelp } from '../lib/errors'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'

export interface ErrorAlertProps {
  error?: unknown
  code?: string
  title?: string
  detail?: string
  status?: 'error' | 'warning'
}

export function ErrorAlert({ error, code, title, detail, status = 'error' }: ErrorAlertProps) {
  const { t } = useI18n()
  const { errorMessage } = useSession()
  const errorHelp = useErrorHelp()
  const showToast = useToast()
  const help = code !== undefined || error !== undefined ? errorHelp(code ?? error) : null
  const message = title ?? errorMessage(error)

  async function copy() {
    if (!help?.command) return
    try {
      await navigator.clipboard.writeText(help.command)
      showToast({ body: t('errorHelp.copied') })
    }
    catch {
      // presse-papiers indisponible : la commande reste sélectionnable
    }
  }

  return (
    <Banner status={status} title={message} collapsible={false} data-testid="error-alert">
      {(help || detail) && (
        <VStack gap={2}>
          {detail && <Text as="p" display="block">{detail}</Text>}
          {help && (
            <>
              <Text as="p" display="block">
                <Text weight="medium">{`${t('errorHelp.cause')} : `}</Text>
                {help.cause}
              </Text>
              <Text as="p" display="block">
                <Text weight="medium">{`${t('errorHelp.action')} : `}</Text>
                {help.action}
              </Text>
              {help.command && (
                <VStack gap={1}>
                  <Text weight="medium">{t('errorHelp.command')}</Text>
                  <HStack gap={2} vAlign="center">
                    <Code data-testid="error-command">{help.command}</Code>
                    <IconButton label={t('errorHelp.copy')} variant="ghost" size="sm" icon={<Icon icon={Copy} />} onClick={() => void copy()} />
                  </HStack>
                </VStack>
              )}
              {(help.doc || help.to) && (
                <HStack gap={2}>
                  {help.doc && <Button label={t('errorHelp.help')} href={help.doc} size="sm" />}
                  {help.to && <Button label={t('errorHelp.open')} href={help.to} size="sm" />}
                </HStack>
              )}
            </>
          )}
        </VStack>
      )}
    </Banner>
  )
}
