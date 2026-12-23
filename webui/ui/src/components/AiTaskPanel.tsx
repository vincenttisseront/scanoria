// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cadre commun d'une sortie IA (équivalent de ai/TaskPanel.vue, CLAUDE.md
// § 3.5) : lecture de la dernière sortie, indicateur d'attente et relecture
// sans recharger la page, demande interactive, mention « proposé par IA » avec
// le modèle et son empreinte, retour 👍/👎 (I24). Texte brut seulement, déjà
// échappé côté serveur et rendu comme du texte. Ne rend rien sans connecteur :
// la page reste identique. Le contenu propre à la tâche est rendu par
// children, qui reçoit la sortie.

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { RotateCw, Sparkles } from 'lucide-react'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { AiFeedback } from './AiFeedback'

export interface AiTask {
  id: string
  status: 'queued' | 'running' | 'done' | 'error' | 'skipped'
  locale: string
  error: string | null
  output: Record<string, unknown> | null
  model: string | null
  model_digest: string | null
  generated_at: string | null
  stale?: boolean
  feedback?: { vote: 1 | -1, correction: string | null } | null
}
interface OutputResponse { enabled: boolean, opt_out: boolean, task: AiTask | null }

/** Relectures au rythme de pollMs avant de ralentir (dix fois moins souvent) : une tâche bloquée ne sollicite pas le serveur sans fin. */
export const SLOW_AFTER = 20

export interface AiTaskPanelProps {
  kind: string
  subjectId: string
  title: string
  /** Route propre à la tâche, qui reçoit subject_id et locale ; sinon /api/ai/output et /api/ai/explain. */
  apiPath?: string
  askLabel?: string
  pollMs?: number
  icon?: ReactNode
  children: (output: Record<string, unknown>, task: AiTask) => ReactNode
}

export function AiTaskPanel({ kind, subjectId, title, apiPath, askLabel, pollMs = 3000, icon, children }: AiTaskPanelProps) {
  const { t, te, locale } = useI18n()
  const { api } = useSession()
  const [data, setData] = useState<OutputResponse | null>(null)
  const [requesting, setRequesting] = useState(false)
  const [polls, setPolls] = useState(0)
  const alive = useRef(true)

  const load = useCallback(async () => {
    const read = apiPath
      ? api<OutputResponse>(apiPath, { query: { subject_id: subjectId, locale } })
      : api<OutputResponse>('/api/ai/output', { query: { kind, subject_id: subjectId, locale } })
    // Première lecture en échec : rien n'est affiché, comme sans connecteur. Relecture en échec : la dernière
    // réponse reste (une tâche en attente ne fait pas disparaître le cadre).
    const out = await read.catch(() => null)
    if (alive.current) setData(previous => out ?? previous)
  }, [api, apiPath, kind, subjectId, locale])

  useEffect(() => {
    alive.current = true
    void load()
    return () => {
      alive.current = false
    }
  }, [load])

  const status = data?.task?.status
  const pending = requesting || status === 'queued' || status === 'running'
  // Tant que la tâche attend ou tourne, la sortie est relue sans recharger la page.
  useEffect(() => {
    if (requesting || (status !== 'queued' && status !== 'running')) return
    const timer = setTimeout(() => {
      setPolls(n => n + 1)
      void load()
    }, polls < SLOW_AFTER ? pollMs : pollMs * 10)
    return () => clearTimeout(timer)
  }, [requesting, status, polls, load, pollMs])

  async function ask() {
    setRequesting(true)
    setPolls(0)
    try {
      if (apiPath) await api(apiPath, { method: 'POST', body: { subject_id: subjectId, locale } })
      else await api('/api/ai/explain', { method: 'POST', body: { kind, subject_id: subjectId, locale } })
    }
    catch {
      // L'erreur éventuelle apparaîtra à la relecture de la sortie.
    }
    await load()
    if (alive.current) setRequesting(false)
  }

  if (!data?.enabled || data.opt_out) return null
  const task = data.task
  const output = task?.status === 'done' ? task.output : null
  const digest = task?.model_digest ? ` (${task.model_digest.slice(0, 12)})` : ''
  const mark = task?.model ? t('ai.explain.mark', { model: `${task.model}${digest}` }) : ''
  const reason = te(`ai.errors.${task?.error ?? ''}`) ? t(`ai.errors.${task?.error}`) : t('ai.errors.internal')
  const retry = <Button label={t('ai.explain.retry')} size="sm" icon={<Icon icon={RotateCw} />} onClick={() => void ask()} />

  return (
    <Card padding={3} width="100%" data-testid={`ai-panel-${kind}`}>
      <VStack gap={2}>
        <HStack gap={2} vAlign="center" hAlign="between" wrap="wrap">
          <HStack gap={1.5} vAlign="center">
            {icon ?? <Icon icon={Sparkles} size="sm" />}
            <Heading level={3}>{title}</Heading>
          </HStack>
          {mark && output && <Badge variant="neutral" label={mark} data-testid="ai-mark" />}
        </HStack>

        {pending && (
          <HStack gap={2} vAlign="center" role="status" data-testid="ai-pending">
            <Spinner size="sm" aria-label={t('ai.explain.pending')} />
            <Text color="secondary">{t('ai.explain.pending')}</Text>
          </HStack>
        )}

        {!pending && output && task && (
          <>
            {children(output, task)}
            {task.stale && (
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Text type="supporting" color="secondary">{t('ai.explain.stale')}</Text>
                {retry}
              </HStack>
            )}
            <AiFeedback taskId={task.id} initial={task.feedback?.vote ?? null} />
          </>
        )}

        {!pending && !output && task?.status === 'error' && (
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Text color="secondary">{t('ai.explain.unavailable', { reason })}</Text>
            {retry}
          </HStack>
        )}

        {!pending && !output && task?.status === 'skipped' && (
          <Text as="p" display="block" color="secondary">{t('ai.explain.unavailable', { reason })}</Text>
        )}

        {!pending && !task && (
          <HStack>
            <Button label={askLabel ?? t('ai.explain.ask')} size="sm" icon={<Icon icon={Sparkles} />} onClick={() => void ask()} />
          </HStack>
        )}
      </VStack>
    </Card>
  )
}
