// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Modale de confirmation de la console (jamais la boîte native du navigateur).
// Avec « ack », une case doit être cochée avant de confirmer.

import { useEffect, useState, type ReactNode } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Dialog, DialogHeader } from '@astryxdesign/core/Dialog'
import { HStack } from '@astryxdesign/core/HStack'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { useI18n } from '../lib/i18n'

export interface ConfirmDialogProps {
  isOpen: boolean
  onOpenChange: (open: boolean) => void
  title: string
  body?: string
  confirmLabel?: string
  /** Action risquée : bouton de confirmation destructif. */
  isDestructive?: boolean
  isLoading?: boolean
  ack?: string
  isDisabled?: boolean
  onConfirm: () => void
  children?: ReactNode
}

export function ConfirmDialog(p: ConfirmDialogProps) {
  const { t } = useI18n()
  const [acknowledged, setAcknowledged] = useState(false)
  useEffect(() => {
    if (p.isOpen) setAcknowledged(false)
  }, [p.isOpen])
  const canConfirm = !p.isDisabled && (!p.ack || acknowledged)
  const close = (open: boolean) => {
    if (!open && p.isLoading) return
    p.onOpenChange(open)
  }

  return (
    <Dialog isOpen={p.isOpen} onOpenChange={close} width={480} purpose={p.isLoading ? 'required' : 'form'}>
      <VStack gap={4} data-testid="confirm-dialog">
        <DialogHeader title={p.title} onOpenChange={p.isLoading ? undefined : close} />
        {p.body && <Text as="p" display="block" color="secondary">{p.body}</Text>}
        {p.children}
        {p.ack && <CheckboxInput label={p.ack} value={acknowledged} onChange={setAcknowledged} />}
        <HStack gap={2} hAlign="end">
          <Button label={t('common.cancel')} variant="ghost" isDisabled={p.isLoading} onClick={() => close(false)} />
          <Button
            label={p.confirmLabel ?? t('common.confirm')}
            variant={p.isDestructive ? 'destructive' : 'primary'}
            isLoading={p.isLoading}
            isDisabled={!canConfirm}
            onClick={p.onConfirm}
          />
        </HStack>
      </VStack>
    </Dialog>
  )
}
