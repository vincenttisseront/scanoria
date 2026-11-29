<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

I21 (0.9) : panneau « Demander à Scanoria », ouvrable depuis toute page de la
console. Questions dans le contexte de la page (projet, analyse, résultat), en
mode global ou sur la documentation ; réponse affichée au fil de l'eau avec un
indicateur d'attente ; chaque réponse est marquée « proposé par IA » (modèle
et empreinte) et cite ses sources en liens de la console. Lecture seule :
l'assistant explique et renvoie vers la page de l'action, il n'agit jamais.
Sans connecteur IA, le panneau n'apparaît pas.
-->

<script setup lang="ts">
interface Citation { n: number, kind: string, ref: string, label: string, url: string }
interface Message {
  id: number
  role: 'user' | 'assistant'
  content: string
  citations: Citation[]
  created_at: string
  ai: { task_id: string, model: string | null, model_digest: string | null } | null
  unsourced: boolean
  vote?: 1 | -1 | null
}
interface Pending { message_id: number, task_id: string | null, status: 'queued' | 'running' | 'failed', error: string | null }
interface Conversation { id: string, context_type: string, context_id: string | null, messages: Message[], pending: Pending | null }
interface ConversationItem { id: string, context_type: string, updated_at: string, title: string }
type ContextChoice = 'page' | 'global' | 'docs'

const { t, te } = useI18n()
const { api, errorMessage } = useApi()
/** Motif d'un refus (projet « aucun envoi à l'IA », archivé, question en attente). */
const reasonOf = (err: unknown) => (err as { data?: { data?: { reason?: string } } })?.data?.data?.reason
const toast = useToast()
const assistant = useAssistant()
const route = useRoute()

const conversation = ref<Conversation | null>(null)
const history = ref<ConversationItem[]>([])
const showHistory = ref(false)
const question = ref('')
const sending = ref(false)
const partial = ref('')
const streaming = ref(false)
const choice = ref<ContextChoice>('page')
const deleteOpen = ref(false)
const deleting = ref(false)
let source: EventSource | null = null
let poll: ReturnType<typeof setTimeout> | null = null

const pageContext = computed(() => assistant.pageContext.value)
const contextItems = computed(() => [
  ...(pageContext.value ? [{ label: t(`assistant.context.${pageContext.value.type}`), value: 'page' }] : []),
  { label: t('assistant.context.global'), value: 'global' },
  { label: t('assistant.context.docs'), value: 'docs' },
])
watch(pageContext, (ctx) => {
  if (!ctx && choice.value === 'page') choice.value = 'global'
  if (ctx && !conversation.value) choice.value = 'page'
}, { immediate: true })

const pending = computed(() => conversation.value?.pending ?? null)
const waiting = computed(() => sending.value || pending.value?.status === 'queued' || pending.value?.status === 'running')
const conversationContext = computed(() => conversation.value
  ? t(`assistant.context.${conversation.value.context_type}`)
  : null)

function stopStream() {
  source?.close()
  source = null
  if (poll) clearTimeout(poll)
  poll = null
  streaming.value = false
}
onBeforeUnmount(stopStream)

// Seule la dernière lecture demandée s'affiche : une réponse lente d'une autre conversation est ignorée.
let loadSeq = 0
async function load(id: string): Promise<void> {
  const seq = ++loadSeq
  const c = await api<Conversation>(`/api/assistant/conversations/${id}`)
  if (seq !== loadSeq) return
  conversation.value = c
  const p = c.pending
  if (p && p.status !== 'failed') follow(id, p.message_id)
}

/** Flux SSE de la réponse ; à défaut (proxy, coupure), relecture régulière de la conversation. */
function follow(id: string, messageId: number) {
  stopStream()
  streaming.value = true
  partial.value = ''
  const finish = async () => {
    stopStream()
    try {
      await load(id)
    }
    catch (err) {
      toast.add({ title: errorMessage(err), color: 'error' })
    }
  }
  if (typeof EventSource === 'undefined') {
    pollUntilSettled(id)
    return
  }
  source = new EventSource(`/api/assistant/conversations/${id}/stream?message=${messageId}`)
  source.addEventListener('partial', (e) => {
    partial.value = (JSON.parse((e as MessageEvent).data) as { text: string }).text
  })
  source.addEventListener('done', () => void finish())
  source.addEventListener('failed', () => void finish())
  source.onerror = () => {
    source?.close()
    source = null
    pollUntilSettled(id)
  }
}

function pollUntilSettled(id: string) {
  poll = setTimeout(async () => {
    try {
      const c = await api<Conversation>(`/api/assistant/conversations/${id}`)
      conversation.value = c
      if (c.pending && c.pending.status !== 'failed') pollUntilSettled(id)
      else stopStream()
    }
    catch {
      stopStream()
    }
  }, 1500)
}

async function send() {
  const q = question.value.trim()
  if (q.length < 2 || waiting.value) return
  sending.value = true
  try {
    let r: { conversation_id: string, message_id: number }
    if (conversation.value) {
      r = await api(`/api/assistant/conversations/${conversation.value.id}/messages`, { method: 'POST', body: { question: q } })
    }
    else {
      const ctx = choice.value === 'page' && pageContext.value ? { context_type: pageContext.value.type, context_id: pageContext.value.id } : { context_type: choice.value === 'page' ? 'global' : choice.value }
      r = await api('/api/assistant/conversations', { method: 'POST', body: { ...ctx, question: q } })
    }
    question.value = ''
    await load(r.conversation_id)
    follow(r.conversation_id, r.message_id)
  }
  catch (err) {
    const reason = reasonOf(err)
    toast.add({ title: reason && te(`assistant.refused.${reason}`) ? t(`assistant.refused.${reason}`) : errorMessage(err), color: 'error' })
  }
  finally {
    sending.value = false
  }
}

async function cancel() {
  if (!conversation.value) return
  try {
    await api(`/api/assistant/conversations/${conversation.value.id}/cancel`, { method: 'POST' })
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  stopStream()
  await load(conversation.value.id).catch(() => {})
}

async function retry() {
  if (!conversation.value) return
  sending.value = true
  try {
    const r = await api<{ conversation_id: string, message_id: number }>(`/api/assistant/conversations/${conversation.value.id}/retry`, { method: 'POST' })
    await load(r.conversation_id)
    follow(r.conversation_id, r.message_id)
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    sending.value = false
  }
}

function newConversation() {
  stopStream()
  loadSeq++
  conversation.value = null
  showHistory.value = false
  partial.value = ''
  choice.value = pageContext.value ? 'page' : 'global'
}

async function openHistory() {
  showHistory.value = !showHistory.value
  if (!showHistory.value) return
  try {
    history.value = (await api<{ items: ConversationItem[] }>('/api/assistant/conversations')).items
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
}

async function pick(id: string) {
  showHistory.value = false
  try {
    await load(id)
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
}

async function remove() {
  if (!conversation.value) return
  deleting.value = true
  try {
    await api(`/api/assistant/conversations/${conversation.value.id}`, { method: 'DELETE' })
    deleteOpen.value = false
    newConversation()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    deleting.value = false
  }
}

function onKey(e: KeyboardEvent) {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault()
    void send()
  }
}

// Une citation ouvre la page de la console ; le panneau reste ouvert.
watch(() => route.fullPath, () => void assistant.refresh())
</script>

<template>
  <div
    class="flex h-full flex-col gap-3"
    data-testid="assistant-panel"
  >
    <div class="flex flex-wrap items-center gap-2">
      <UButton
        size="xs"
        color="neutral"
        variant="ghost"
        icon="i-lucide-plus"
        :label="t('assistant.new')"
        data-testid="assistant-new"
        @click="newConversation"
      />
      <UButton
        size="xs"
        color="neutral"
        variant="ghost"
        icon="i-lucide-history"
        :label="t('assistant.history')"
        data-testid="assistant-history"
        @click="openHistory"
      />
      <UButton
        v-if="conversation"
        size="xs"
        color="error"
        variant="ghost"
        icon="i-lucide-trash-2"
        :aria-label="t('assistant.delete')"
        :title="t('assistant.delete')"
        @click="deleteOpen = true"
      />
    </div>

    <div
      v-if="showHistory"
      class="space-y-1 rounded border border-default p-2"
      data-testid="assistant-history-list"
    >
      <p
        v-if="!history.length"
        class="text-sm text-muted"
      >
        {{ t('assistant.noHistory') }}
      </p>
      <button
        v-for="h in history"
        :key="h.id"
        type="button"
        class="block w-full truncate rounded px-2 py-1 text-left text-sm hover:bg-elevated"
        @click="pick(h.id)"
      >
        <span class="text-muted">{{ t(`assistant.context.${h.context_type}`) }} ·</span> {{ h.title }}
      </button>
      <p class="pt-1 text-xs text-muted">
        {{ t('assistant.retention', { days: assistant.retentionDays.value }) }}
      </p>
    </div>

    <div
      v-if="!conversation"
      class="space-y-2"
    >
      <UFormField :label="t('assistant.context.label')">
        <USelect
          v-model="choice"
          :items="contextItems"
          class="w-full"
          data-testid="assistant-context"
        />
      </UFormField>
      <p class="text-sm text-muted">
        {{ t('assistant.intro') }}
      </p>
    </div>
    <p
      v-else
      class="text-xs text-muted"
    >
      {{ t('assistant.context.label') }} : {{ conversationContext }}
    </p>

    <div
      class="min-h-0 flex-1 space-y-3 overflow-y-auto"
      aria-live="polite"
    >
      <template v-if="conversation">
        <div
          v-for="m in conversation.messages"
          :key="m.id"
          :class="m.role === 'user' ? 'ml-6 rounded bg-elevated p-2 text-sm' : 'space-y-2 rounded border border-default p-2 text-sm'"
          :data-testid="`assistant-message-${m.role}`"
        >
          <p class="whitespace-pre-wrap break-words">
            {{ m.content }}
          </p>
          <template v-if="m.role === 'assistant'">
            <ul
              v-if="m.citations.length"
              class="space-y-0.5 text-xs"
              data-testid="assistant-citations"
            >
              <li
                v-for="c in m.citations"
                :key="c.n"
              >
                <NuxtLink
                  :to="c.url"
                  class="text-primary hover:underline"
                >
                  [{{ c.n }}] {{ c.label }}
                </NuxtLink>
              </li>
            </ul>
            <UAlert
              v-if="m.unsourced"
              color="warning"
              variant="subtle"
              icon="i-lucide-triangle-alert"
              :title="t('assistant.unsourced')"
              data-testid="assistant-unsourced"
            />
            <div class="flex flex-wrap items-center justify-between gap-2">
              <UBadge
                color="neutral"
                variant="subtle"
                size="sm"
                icon="i-lucide-sparkles"
                :label="t('assistant.proposedBy', { model: m.ai?.model ?? '?', digest: (m.ai?.model_digest ?? '').slice(0, 12) })"
              />
              <AiFeedback
                v-if="m.ai"
                :task-id="m.ai.task_id"
                :initial="m.vote ? { vote: m.vote, correction: null } : null"
                :endpoint="`/api/assistant/messages/${m.id}/feedback`"
              />
            </div>
          </template>
        </div>

        <div
          v-if="waiting"
          class="space-y-2 rounded border border-dashed border-default p-2 text-sm"
          data-testid="assistant-waiting"
        >
          <p
            v-if="partial"
            class="whitespace-pre-wrap break-words"
          >
            {{ partial }}
          </p>
          <div class="flex items-center justify-between gap-2 text-muted">
            <span class="flex items-center gap-2">
              <UIcon
                name="i-lucide-loader-circle"
                class="size-4 animate-spin"
              />
              {{ pending?.status === 'queued' && !partial ? t('assistant.queued') : t('assistant.answering') }}
            </span>
            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              icon="i-lucide-square"
              :label="t('assistant.stop')"
              :disabled="!pending"
              data-testid="assistant-stop"
              @click="cancel"
            />
          </div>
        </div>

        <UAlert
          v-if="pending?.status === 'failed' && !sending"
          color="error"
          variant="subtle"
          icon="i-lucide-circle-x"
          :title="t('assistant.failed')"
          :description="t(`assistant.errors.${pending.error === 'cancelled' ? 'cancelled' : 'other'}`)"
          data-testid="assistant-failed"
        >
          <template #actions>
            <UButton
              size="xs"
              :label="t('assistant.retry')"
              :loading="sending"
              data-testid="assistant-retry"
              @click="retry"
            />
          </template>
        </UAlert>
      </template>
    </div>

    <div class="space-y-2">
      <UTextarea
        v-model="question"
        :rows="3"
        :maxlength="1000"
        :placeholder="t('assistant.placeholder')"
        :disabled="waiting"
        class="w-full"
        data-testid="assistant-question"
        @keydown="onKey"
      />
      <div class="flex items-center justify-between gap-2">
        <p class="text-xs text-muted">
          {{ t('assistant.readOnly') }}
        </p>
        <UButton
          icon="i-lucide-send"
          :label="t('assistant.send')"
          :loading="sending"
          :disabled="question.trim().length < 2 || waiting"
          data-testid="assistant-send"
          @click="send"
        />
      </div>
    </div>

    <ConfirmModal
      v-model:open="deleteOpen"
      :title="t('assistant.deleteTitle')"
      :body="t('assistant.deleteBody')"
      color="error"
      :loading="deleting"
      @confirm="remove"
    />
  </div>
</template>
