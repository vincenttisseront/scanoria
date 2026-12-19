// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Modale de confirmation de la console (jamais la boîte native du navigateur).
// Avec « ack », une case doit être cochée avant de confirmer.

import { useEffect, useState, type ReactNode } from 'react'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Text } from '@astryxdesign/core/Text'
import { useI18n } from '../lib/i18n'
import { FormDialog } from './FormDialog'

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
  return (
    <FormDialog
      isOpen={p.isOpen}
      onOpenChange={p.onOpenChange}
      title={p.title}
      submitLabel={p.confirmLabel ?? t('common.confirm')}
      isDestructive={p.isDestructive}
      isLoading={p.isLoading}
      isSubmitDisabled={p.isDisabled || (!!p.ack && !acknowledged)}
      onSubmit={p.onConfirm}
      testId="confirm-dialog"
    >
      {p.body && <Text as="p" display="block" color="secondary">{p.body}</Text>}
      {p.children}
      {p.ack && <CheckboxInput label={p.ack} value={acknowledged} onChange={setAcknowledged} />}
    </FormDialog>
  )
}
