// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Modale de formulaire de la console : titre, contenu, Annuler et un bouton
// d'action. Fermeture impossible pendant l'enregistrement.

import type { ReactNode } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { Dialog, DialogHeader } from '@astryxdesign/core/Dialog'
import { HStack } from '@astryxdesign/core/HStack'
import { VStack } from '@astryxdesign/core/VStack'
import { useI18n } from '../lib/i18n'

export interface FormDialogProps {
  isOpen: boolean
  onOpenChange: (open: boolean) => void
  title: string
  submitLabel: string
  isDestructive?: boolean
  isLoading?: boolean
  isSubmitDisabled?: boolean
  onSubmit: () => void
  children?: ReactNode
  testId?: string
}

export function FormDialog(p: FormDialogProps) {
  const { t } = useI18n()
  const close = (open: boolean) => {
    if (!open && p.isLoading) return
    p.onOpenChange(open)
  }
  return (
    <Dialog isOpen={p.isOpen} onOpenChange={close} width={480} purpose={p.isLoading ? 'required' : 'form'}>
      <VStack gap={4} data-testid={p.testId ?? 'form-dialog'}>
        <DialogHeader title={p.title} onOpenChange={p.isLoading ? undefined : close} />
        {p.children}
        <HStack gap={2} hAlign="end">
          <Button label={t('common.cancel')} variant="ghost" isDisabled={p.isLoading} onClick={() => close(false)} />
          <Button
            label={p.submitLabel}
            variant={p.isDestructive ? 'destructive' : 'primary'}
            isLoading={p.isLoading}
            isDisabled={p.isSubmitDisabled}
            onClick={p.onSubmit}
          />
        </HStack>
      </VStack>
    </Dialog>
  )
}
