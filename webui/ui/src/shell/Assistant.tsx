// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Assistant « Demander à Scanoria » (I21, équivalent de assistant/Launcher.vue
// et Panel.vue) : bouton présent sur toutes les pages, masqué sans connecteur
// IA, et panneau latéral. Réponse au fil de l'eau, marquée « proposé par IA »,
// avec ses sources. Lecture seule : l'assistant explique, il n'agit jamais.
// Aucune page migrée n'affiche un projet, une analyse ou un résultat : seuls
// les contextes « tous les projets » et « documentation » sont proposés ici.

import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { DialogHeader } from '@astryxdesign/core/Dialog'
import { Drawer } from '@astryxdesign/core/Drawer'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Link } from '@astryxdesign/core/Link'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { History, MessageCircleQuestionMark, Plus, Send, Square, Trash2 } from 'lucide-react'
import { AiFeedback } from '../components/AiFeedback'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { ApiError } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'

interface Message {
  id: number
  role: 'user' | 'assistant'
  content: string
  citations: { n: number, label: string, url: string }[]
  ai: { task_id: string, model: string | null, model_digest: string | null } | null
  unsourced: boolean
  vote?: 1 | -1 | null
}
interface Conversation {
  id: string
  context_type: string
  messages: Message[]
  pending: { message_id: number, status: 'queued' | 'running' | 'failed', error: string | null } | null
}
interface HistoryItem { id: string, context_type: string, title: string }
interface Started { conversation_id: string, message_id: number }

const BASE = '/api/assistant/conversations'
const POLL_MS = 1500
/** Relectures ratées de suite avant d'abandonner (coupure réseau passagère). */
const MAX_POLL_ERRORS = 5
const MAX_QUESTION = 1000

export function AssistantLauncher() {
  const { t } = useI18n()
  const { api } = useSession()
  const [status, setStatus] = useState<{ enabled: boolean, retention_days?: number }>({ enabled: false })
  const [isOpen, setOpen] = useState(false)
  useEffect(() => {
    api<typeof status>('/api/assistant').then(setStatus, () => { /* sans connecteur IA : bouton masqué */ })
  }, [api])
  if (!status.enabled) return null
  return (
    <>
      <Button
        label={t('assistant.open')}
        variant="primary"
        elevation="med"
        icon={<Icon icon={MessageCircleQuestionMark} />}
        style={{ position: 'fixed', insetInlineEnd: 16, insetBlockEnd: 16, zIndex: 40 }}
        onClick={() => setOpen(true)}
        data-testid="assistant-open"
      />
      <Drawer isOpen={isOpen} onOpenChange={setOpen} label={t('assistant.title')} width={512} hasScrim={false} padding={4}>
        <VStack gap={4}>
          <DialogHeader title={t('assistant.title')} subtitle={t('assistant.subtitle')} onOpenChange={setOpen} />
          <AssistantPanel retentionDays={status.retention_days ?? 30} />
        </VStack>
      </Drawer>
    </>
  )
}

/** Conversation affichée : chargement, flux de la réponse, envoi, arrêt, reprise. */
function useConversation() {
  const { t, te } = useI18n()
  const { api, errorMessage } = useSession()
  const showToast = useToast()
  const [conversation, setConversation] = useState<Conversation | null>(null)
  const [partial, setPartial] = useState('')
  const [isSending, setSending] = useState(false)
  const source = useRef<EventSource | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  // Seule la dernière lecture demandée s'affiche : une réponse lente d'une autre conversation est ignorée.
  const seq = useRef(0)

  const fail = useCallback((err: unknown) => {
    // Motif d'un refus : question en attente, trop de questions…
    const reason = err instanceof ApiError ? err.reason : undefined
    showToast({ body: reason && te(`assistant.refused.${reason}`) ? t(`assistant.refused.${reason}`) : errorMessage(err), type: 'error' })
  }, [showToast, t, te, errorMessage])

  const stop = useCallback(() => {
    source.current?.close()
    source.current = null
    clearTimeout(timer.current)
  }, [])
  useEffect(() => () => {
    seq.current++
    stop()
  }, [stop])

  const load = useCallback(async (id: string) => {
    stop()
    const mine = ++seq.current
    /** Lecture de la conversation ; la relit tant qu'une réponse est attendue sans flux. */
    const read = async (follow: boolean) => {
      const c = await api<Conversation>(`${BASE}/${id}`)
      if (mine !== seq.current) return
      setConversation(c)
      setPartial('')
      if (!c.pending || c.pending.status === 'failed') return
      if (follow && typeof EventSource !== 'undefined') stream(c.pending.message_id)
      else poll()
    }
    let errors = 0
    const poll = () => {
      timer.current = setTimeout(reread, POLL_MS)
    }
    /** Relecture après une réponse attendue : plusieurs essais, puis échec affiché avec « Réessayer ». */
    const reread = () => {
      read(false).then(() => {
        errors = 0
      }, (err: unknown) => {
        if (mine !== seq.current) return
        if (++errors < MAX_POLL_ERRORS) return poll()
        fail(err)
        setConversation(c => c?.pending ? { ...c, pending: { ...c.pending, status: 'failed', error: null } } : c)
      })
    }
    /** Flux SSE de la réponse ; à défaut (proxy, coupure), relecture régulière. */
    const stream = (messageId: number) => {
      const es = new EventSource(`${BASE}/${id}/stream?message=${messageId}`)
      source.current = es
      const finish = () => {
        es.close()
        reread()
      }
      es.addEventListener('partial', e => setPartial((JSON.parse((e as MessageEvent<string>).data) as { text: string }).text))
      es.addEventListener('done', finish)
      es.addEventListener('failed', finish)
      es.onerror = () => {
        es.close()
        poll()
      }
    }
    await read(true)
  }, [api, fail, stop])

  /** Appel qui démarre une réponse, puis suivi de celle-ci ; vrai si la question est partie. */
  async function start(url: string, body?: unknown): Promise<boolean> {
    setSending(true)
    try {
      const r = await api<Started>(url, { method: 'POST', body })
      await load(r.conversation_id)
      return true
    }
    catch (err) {
      fail(err)
      return false
    }
    finally {
      setSending(false)
    }
  }

  function reset() {
    stop()
    seq.current++
    setConversation(null)
    setPartial('')
  }

  const current = conversation ? `${BASE}/${conversation.id}` : BASE
  return {
    conversation,
    partial,
    isSending,
    fail,
    reset,
    open: (id: string) => void load(id).catch(fail),
    ask: (question: string, context: string) => conversation
      ? start(`${current}/messages`, { question })
      : start(BASE, { context_type: context, question }),
    retry: () => void start(`${current}/retry`),
    async cancel() {
      if (!conversation) return
      await api(`${current}/cancel`, { method: 'POST' }).catch(fail)
      await load(conversation.id).catch(fail)
    },
    async remove() {
      try {
        await api(current, { method: 'DELETE' })
        reset()
      }
      catch (err) {
        fail(err)
      }
    },
  }
}

function MessageCard({ message: m }: { message: Message }) {
  const { t } = useI18n()
  const text = <Text as="p" display="block" style={{ whiteSpace: 'pre-wrap' }}>{m.content}</Text>
  if (m.role === 'user') return <Card variant="muted" padding={2} data-testid="assistant-message-user">{text}</Card>
  return (
    <Card padding={3} data-testid="assistant-message-assistant">
      <VStack gap={2}>
        {text}
        {m.citations.map(c => <Link key={c.n} href={c.url} isStandalone>{`[${c.n}] ${c.label}`}</Link>)}
        {m.unsourced && <Banner status="warning" collapsible={false} title={t('assistant.unsourced')} />}
        <HStack gap={2} vAlign="center" hAlign="between" wrap="wrap">
          <Badge variant="neutral" label={t('assistant.proposedBy', { model: m.ai?.model ?? '?', digest: (m.ai?.model_digest ?? '').slice(0, 12) })} />
          {m.ai && <AiFeedback endpoint={`/api/assistant/messages/${m.id}/feedback`} initial={m.vote ?? null} />}
        </HStack>
      </VStack>
    </Card>
  )
}

export function AssistantPanel({ retentionDays }: { retentionDays: number }) {
  const { t } = useI18n()
  const { api } = useSession()
  const chat = useConversation()
  const { conversation, isSending } = chat
  const [history, setHistory] = useState<HistoryItem[] | null>(null)
  const [context, setContext] = useState('global')
  const [question, setQuestion] = useState('')
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [isDeleting, setDeleting] = useState(false)

  const pending = conversation?.pending ?? null
  const isWaiting = isSending || pending?.status === 'queued' || pending?.status === 'running'
  const canSend = question.trim().length >= 2 && !isWaiting

  async function send() {
    if (canSend && await chat.ask(question.trim(), context)) setQuestion('')
  }
  function onKeyDown(e: KeyboardEvent) {
    if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return
    e.preventDefault()
    void send()
  }
  async function toggleHistory() {
    if (history) {
      setHistory(null)
      return
    }
    try {
      setHistory((await api<{ items: HistoryItem[] }>(BASE)).items)
    }
    catch (err) {
      chat.fail(err)
    }
  }
  async function remove() {
    setDeleting(true)
    await chat.remove()
    setDeleting(false)
    setDeleteOpen(false)
  }

  return (
    <VStack gap={3} data-testid="assistant-panel">
      <HStack gap={1} vAlign="center" wrap="wrap">
        <Button
          label={t('assistant.new')}
          size="sm"
          variant="ghost"
          icon={<Icon icon={Plus} />}
          onClick={() => {
            chat.reset()
            setHistory(null)
          }}
        />
        <Button label={t('assistant.history')} size="sm" variant="ghost" icon={<Icon icon={History} />} aria-expanded={!!history} onClick={() => void toggleHistory()} />
        {conversation && <IconButton label={t('assistant.delete')} size="sm" variant="ghost" icon={<Icon icon={Trash2} />} onClick={() => setDeleteOpen(true)} />}
      </HStack>

      {history && (
        <Card padding={2} data-testid="assistant-history-list">
          <VStack gap={1}>
            {!history.length && <Text color="secondary">{t('assistant.noHistory')}</Text>}
            {history.map(h => (
              <Button
                key={h.id}
                label={`${t(`assistant.context.${h.context_type}`)} · ${h.title}`}
                size="sm"
                variant="ghost"
                onClick={() => {
                  setHistory(null)
                  chat.open(h.id)
                }}
              />
            ))}
            <Text type="supporting" color="secondary">{t('assistant.retention', { days: retentionDays })}</Text>
          </VStack>
        </Card>
      )}

      {conversation
        ? <Text type="supporting" color="secondary">{`${t('assistant.context.label')} : ${t(`assistant.context.${conversation.context_type}`)}`}</Text>
        : (
            <>
              <Selector
                label={t('assistant.context.label')}
                value={context}
                options={['global', 'docs'].map(v => ({ value: v, label: t(`assistant.context.${v}`) }))}
                onChange={v => v && setContext(v)}
              />
              <Text as="p" display="block" color="secondary">{t('assistant.intro')}</Text>
            </>
          )}

      <VStack gap={3} aria-live="polite">
        {conversation?.messages.map(m => <MessageCard key={m.id} message={m} />)}
        {isWaiting && (
          <Card padding={3} data-testid="assistant-waiting">
            <VStack gap={2}>
              {chat.partial && <Text as="p" display="block" style={{ whiteSpace: 'pre-wrap' }}>{chat.partial}</Text>}
              <HStack gap={2} vAlign="center" hAlign="between">
                <Spinner size="sm" label={t(pending?.status === 'queued' && !chat.partial ? 'assistant.queued' : 'assistant.answering')} />
                <Button label={t('assistant.stop')} size="sm" variant="ghost" icon={<Icon icon={Square} />} isDisabled={!pending} onClick={() => void chat.cancel()} />
              </HStack>
            </VStack>
          </Card>
        )}
        {pending?.status === 'failed' && !isSending && (
          <Banner
            status="error"
            title={t('assistant.failed')}
            description={t(`assistant.errors.${pending.error === 'cancelled' ? 'cancelled' : 'other'}`)}
            endContent={<Button label={t('assistant.retry')} size="sm" onClick={chat.retry} />}
          />
        )}
      </VStack>

      <TextArea
        label={t('assistant.placeholder')}
        isLabelHidden
        placeholder={t('assistant.placeholder')}
        rows={3}
        value={question}
        isDisabled={isWaiting}
        onChange={v => setQuestion(v.slice(0, MAX_QUESTION))}
        onKeyDown={onKeyDown}
        data-testid="assistant-question"
      />
      <HStack gap={2} vAlign="center" hAlign="between">
        <Text type="supporting" color="secondary">{t('assistant.readOnly')}</Text>
        <Button label={t('assistant.send')} variant="primary" icon={<Icon icon={Send} />} isLoading={isSending} isDisabled={!canSend} onClick={() => void send()} />
      </HStack>

      <ConfirmDialog
        isOpen={deleteOpen}
        onOpenChange={setDeleteOpen}
        title={t('assistant.deleteTitle')}
        body={t('assistant.deleteBody')}
        confirmLabel={t('assistant.delete')}
        isDestructive
        isLoading={isDeleting}
        onConfirm={() => void remove()}
      />
    </VStack>
  )
}
