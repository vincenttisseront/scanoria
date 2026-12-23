// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Retour sur une sortie IA (I24, équivalent de ai/Feedback.vue) : 👍/👎 et
// correction facultative dans une modale. Le retour sert à mesurer l'accord
// IA/humain ; il n'est jamais envoyé au modèle.

import { useState } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { useToast } from '@astryxdesign/core/Toast'
import { Pencil, ThumbsDown, ThumbsUp } from 'lucide-react'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { FormDialog } from './FormDialog'

type Vote = 1 | -1
const MAX_CORRECTION = 4000

/**
 * endpoint : route qui connaît déjà la sortie jugée (réponse de l'assistant, auteur seulement).
 * taskId : sortie d'une tâche IA, jugée par la route commune /api/ai/feedback.
 */
export function AiFeedback({ endpoint, taskId, initial }: { endpoint?: string, taskId?: string, initial: Vote | null }) {
  const { t } = useI18n()
  const { api, errorMessage } = useSession()
  const showToast = useToast()
  const [vote, setVote] = useState<Vote | null>(initial)
  const [busy, setBusy] = useState<Vote | 'correction' | null>(null)
  const [isOpen, setOpen] = useState(false)
  const [correction, setCorrection] = useState('')

  async function send(v: Vote, text?: string) {
    setBusy(text ? 'correction' : v)
    try {
      const body = { vote: v, ...(text ? { correction: text } : {}) }
      await api(endpoint ?? '/api/ai/feedback', { method: 'POST', body: endpoint ? body : { task_id: taskId, ...body } })
      setVote(v)
      setOpen(false)
      showToast({ body: t('ai.feedback.thanks') })
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setBusy(null)
    }
  }

  const voteButton = (v: Vote, label: string, icon: typeof ThumbsUp) => (
    <IconButton
      label={label}
      size="sm"
      variant={vote === v ? 'secondary' : 'ghost'}
      aria-pressed={vote === v}
      icon={<Icon icon={icon} />}
      isLoading={busy === v}
      isDisabled={busy !== null && busy !== v}
      onClick={() => void send(v)}
    />
  )
  return (
    <HStack gap={1} vAlign="center" data-testid="ai-feedback">
      {voteButton(1, t('ai.feedback.useful'), ThumbsUp)}
      {voteButton(-1, t('ai.feedback.notUseful'), ThumbsDown)}
      <Button label={t('ai.feedback.correct')} size="sm" variant="ghost" icon={<Icon icon={Pencil} />} isDisabled={busy !== null} onClick={() => setOpen(true)} />
      <FormDialog
        isOpen={isOpen}
        onOpenChange={setOpen}
        title={t('ai.feedback.correctionTitle')}
        submitLabel={t('ai.feedback.send')}
        isLoading={busy === 'correction'}
        isSubmitDisabled={!correction.trim()}
        onSubmit={() => void send(-1, correction.trim())}
        testId="ai-correction"
      >
        <Text as="p" display="block" color="secondary">{t('ai.feedback.correctionHelp')}</Text>
        <TextArea label={t('ai.feedback.correctionLabel')} rows={4} value={correction} onChange={v => setCorrection(v.slice(0, MAX_CORRECTION))} />
      </FormDialog>
    </HStack>
  )
}
